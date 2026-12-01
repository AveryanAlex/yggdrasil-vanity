use crate::{handler::handle_keypair, Args};
use chrono::{SecondsFormat, Utc};
use ed25519_dalek::SigningKey;
use rand::RngCore;
use rayon::prelude::*;
use regex::Regex;
use std::ffi::{c_char, c_int, c_void, CStr};
use std::fs::File;
use std::ptr;
use std::slice;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Mutex;
use std::time::Instant;

#[repr(C)]
struct Memory {
    seeds: *mut [u8; 32],
    keys: *const [u8; 32],
    masks: *const u8,
}

extern "C" {
    fn ygg_metal_open(
        source: *const u8,
        source_len: usize,
        table: *const u8,
        table_len: usize,
        count: u32,
        shared: *mut Memory,
        error: *mut c_char,
        error_len: usize,
    ) -> *mut c_void;
    fn ygg_metal_batch(
        gpu: *mut c_void,
        count: u32,
        height: u32,
        hextet: u32,
        error: *mut c_char,
        error_len: usize,
    ) -> c_int;
    fn ygg_metal_close(gpu: *mut c_void);
}

struct Metal {
    gpu: *mut c_void,
    shared: Memory,
    capacity: usize,
}

impl Drop for Metal {
    fn drop(&mut self) {
        unsafe { ygg_metal_close(self.gpu) };
    }
}

impl Metal {
    fn new(capacity: usize) -> Result<Self, String> {
        let count =
            u32::try_from(capacity).map_err(|_| "Metal batch exceeds 32-bit index range")?;
        let source = include_bytes!("../metal/search.metal");
        let table = include_bytes!("../metal/basepoint.bin");
        let mut shared = Memory {
            seeds: ptr::null_mut(),
            keys: ptr::null(),
            masks: ptr::null(),
        };
        let mut error = [0; 1024];
        let gpu = unsafe {
            ygg_metal_open(
                source.as_ptr(),
                source.len(),
                table.as_ptr(),
                table.len(),
                count,
                &mut shared,
                error.as_mut_ptr(),
                error.len(),
            )
        };
        if gpu.is_null() {
            return Err(unsafe { CStr::from_ptr(error.as_ptr()) }
                .to_string_lossy()
                .into_owned());
        }
        let mut engine = Self {
            gpu,
            shared,
            capacity,
        };
        engine.self_test()?;
        Ok(engine)
    }

    fn seeds_mut(&mut self) -> &mut [[u8; 32]] {
        // All three buffers are retained by gpu. Dispatch is synchronous and
        // requires &mut self, so a GPU dispatch cannot overlap host borrows.
        unsafe { slice::from_raw_parts_mut(self.shared.seeds, self.capacity) }
    }

    fn compute(&mut self, count: usize, height: u8, hextet: Option<u16>) -> Result<(), String> {
        assert!(count > 0 && count <= self.capacity);
        let mut error = [0; 1024];
        if unsafe {
            ygg_metal_batch(
                self.gpu,
                count as u32,
                u32::from(height),
                hextet.map_or(u32::MAX, u32::from),
                error.as_mut_ptr(),
                error.len(),
            )
        } == 0
        {
            return Err(unsafe { CStr::from_ptr(error.as_ptr()) }
                .to_string_lossy()
                .into_owned());
        }
        Ok(())
    }

    fn self_test(&mut self) -> Result<(), String> {
        // Exercise all eight inversion lanes, a partial final group, and both
        // paths through the GPU height filter before processing random seeds.
        let count = self.capacity.min(17);
        let seeds = &mut self.seeds_mut()[..count];
        for (i, seed) in seeds.iter_mut().enumerate() {
            *seed = [i as u8; 32];
        }
        // Seed 918 in little-endian has a public key of height 10.
        seeds[0][..4].copy_from_slice(&918u32.to_le_bytes());
        let keys: Vec<_> = seeds
            .iter()
            .map(|seed| SigningKey::from_bytes(seed).verifying_key().to_bytes())
            .collect();
        for minimum in [0, 2, 8, 10, 11] {
            self.compute(count, minimum, None)?;
            for (i, expected) in keys.iter().enumerate() {
                let prefix = u16::from_be_bytes([expected[0], expected[1]]);
                let qualifies = prefix.leading_zeros() >= u32::from(minimum);
                unsafe {
                    let matched = *self.shared.masks.add(i / 8) & (1 << (i % 8)) != 0;
                    if qualifies != matched || (matched && *self.shared.keys.add(i) != *expected) {
                        return Err(
                            "Metal Ed25519 public key or height filter failed self-test".into()
                        );
                    }
                }
            }
        }
        // The address of the height-10 fixture ends in d64c:42c.
        for (hextet, expected_mask) in [(0xd64c, 1), (0x1234, 0)] {
            self.compute(1, 10, Some(hextet))?;
            if unsafe { *self.shared.masks } != expected_mask {
                return Err("Metal address hextet filter failed self-test".into());
            }
        }
        Ok(())
    }

    fn candidates(&self, f: impl Fn(&[u8; 32], &[u8; 32]) + Sync) {
        let (seeds, keys, masks) = unsafe {
            (
                slice::from_raw_parts(self.shared.seeds, self.capacity),
                slice::from_raw_parts(self.shared.keys, self.capacity),
                slice::from_raw_parts(self.shared.masks, self.capacity.div_ceil(8)),
            )
        };
        masks.par_iter().enumerate().for_each(|(group, &mask)| {
            let mut hits = mask;
            while hits != 0 {
                let index = group * 8 + hits.trailing_zeros() as usize;
                f(&seeds[index], &keys[index]);
                hits &= hits - 1;
            }
        });
    }
}

pub fn run_metal(
    args: &Args,
    regexes: &[String],
    compiled_regexes: Vec<Regex>,
    csv_file: &Option<Mutex<File>>,
) -> Result<(), String> {
    let hextet = match regexes {
        [pattern]
            if pattern
                .split(':')
                .all(|part| part.len() == 4 && part.bytes().all(|b| b.is_ascii_hexdigit())) =>
        {
            u16::from_str_radix(&pattern[..4], 16).ok()
        }
        _ => None,
    };
    let mut metal = Metal::new(args.threads)?;
    let best: Vec<_> = regexes.iter().map(|_| AtomicU8::new(0)).collect();
    let mut start = Instant::now();
    let mut generated = 0u64;
    loop {
        // ThreadRng is seeded by the OS. Every slot gets a fresh 32-byte seed.
        metal.seeds_mut().par_chunks_mut(4096).for_each(|chunk| {
            rand::thread_rng().fill_bytes(chunk.as_flattened_mut());
        });
        let minimum = best
            .iter()
            .map(|x| x.load(Ordering::Relaxed))
            .min()
            .unwrap_or(0);
        metal.compute(args.threads, minimum, hextet)?;
        metal.candidates(|seed, pk| {
            handle_keypair(seed, pk, regexes, &compiled_regexes, &best, csv_file);
        });
        generated += args.threads as u64;
        let elapsed = start.elapsed();
        if elapsed.as_secs() >= args.log_interval {
            eprintln!(
                "{} Hashrate: {:.2} MH/s",
                Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
                generated as f64 / elapsed.as_secs_f64() / 1_000_000.0
            );
            start = Instant::now();
            generated = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Metal;

    #[test]
    #[ignore = "requires a Metal device"]
    fn verifies_public_keys_and_filters_on_device() {
        Metal::new(17).unwrap();
    }
}
