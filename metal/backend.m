#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

@interface VanityGPU : NSObject
@property(strong) id<MTLCommandQueue> queue;
@property(strong) id<MTLComputePipelineState> pipeline;
@property(strong) id<MTLBuffer> table;
@property(strong) id<MTLBuffer> seeds;
@property(strong) id<MTLBuffer> keys;
@property(strong) id<MTLBuffer> masks;
@end

@implementation VanityGPU
- (void)dealloc {
    if (_seeds) memset_s(_seeds.contents, _seeds.length, 0, _seeds.length);
}
@end

// These shared buffers are owned by the returned context until ygg_metal_close.
typedef struct {
    uint8_t *seeds, *keys, *masks;
} Memory;

static void write_error(char *error, size_t length, NSString *message) {
    snprintf(error, length, "%s", message.UTF8String);
}

void *ygg_metal_open(const uint8_t *source, size_t source_len, const uint8_t *table,
                     size_t table_len, uint32_t count, Memory *shared, char *error, size_t length) {
    @autoreleasepool {
        id<MTLDevice> device = MTLCreateSystemDefaultDevice();
        if (!device) {
            write_error(error, length, @"no Metal device available");
            return NULL;
        }
        if (count == 0 || (size_t)count * 32 > device.maxBufferLength) {
            write_error(error, length, @"batch exceeds Metal buffer limits");
            return NULL;
        }
        NSString *text = [[NSString alloc] initWithBytes:source length:source_len encoding:NSUTF8StringEncoding];
        NSError *detail = nil;
        id<MTLLibrary> library = [device newLibraryWithSource:text options:nil error:&detail];
        id<MTLFunction> function = [library newFunctionWithName:@"search"];
        if (!function) {
            write_error(error, length, detail.localizedDescription ?: @"Metal search kernel missing");
            return NULL;
        }
        VanityGPU *gpu = [VanityGPU new];
        gpu.pipeline = [device newComputePipelineStateWithFunction:function error:&detail];
        if (!gpu.pipeline) {
            write_error(error, length, detail.localizedDescription ?: @"Metal pipeline creation failed");
            return NULL;
        }
        gpu.queue = [device newCommandQueue];
        gpu.table = [device newBufferWithBytes:table length:table_len options:MTLResourceStorageModeShared];
        gpu.seeds = [device newBufferWithLength:(size_t)count * 32 options:MTLResourceStorageModeShared];
        gpu.keys = [device newBufferWithLength:(size_t)count * 32 options:MTLResourceStorageModeShared];
        gpu.masks = [device newBufferWithLength:((size_t)count + 7) / 8 options:MTLResourceStorageModeShared];
        if (!gpu.queue || !gpu.table || !gpu.seeds || !gpu.keys || !gpu.masks) {
            write_error(error, length, @"could not allocate Metal buffers or queue");
            return NULL;
        }
        shared->seeds = gpu.seeds.contents;
        shared->keys = gpu.keys.contents;
        shared->masks = gpu.masks.contents;
        fprintf(stderr, "Initializing Metal GPU %s\n", device.name.UTF8String);
        return (__bridge_retained void *)gpu;
    }
}

int ygg_metal_batch(void *ptr, uint32_t count, uint32_t height, uint32_t hextet, char *error, size_t length) {
    @autoreleasepool {
        VanityGPU *gpu = (__bridge VanityGPU *)ptr;
        id<MTLCommandBuffer> cmd = [gpu.queue commandBuffer];
        id<MTLComputeCommandEncoder> encoder = [cmd computeCommandEncoder];
        if (!encoder) {
            write_error(error, length, @"could not create Metal command encoder");
            return 0;
        }
        [encoder setComputePipelineState:gpu.pipeline];
        [encoder setBuffer:gpu.table offset:0 atIndex:0];
        [encoder setBuffer:gpu.seeds offset:0 atIndex:1];
        [encoder setBuffer:gpu.keys offset:0 atIndex:2];
        [encoder setBuffer:gpu.masks offset:0 atIndex:3];
        [encoder setBytes:&count length:sizeof(count) atIndex:4];
        [encoder setBytes:&height length:sizeof(height) atIndex:5];
        [encoder setBytes:&hextet length:sizeof(hextet) atIndex:6];
        NSUInteger threads = ((size_t)count + 7) / 8;
        NSUInteger width = MIN((NSUInteger)256, gpu.pipeline.maxTotalThreadsPerThreadgroup);
        [encoder dispatchThreads:MTLSizeMake(threads, 1, 1) threadsPerThreadgroup:MTLSizeMake(width, 1, 1)];
        [encoder endEncoding];
        [cmd commit];
        [cmd waitUntilCompleted];
        if (cmd.status != MTLCommandBufferStatusCompleted) {
            write_error(error, length, cmd.error.localizedDescription ?: @"Metal dispatch failed");
            return 0;
        }
        return 1;
    }
}

void ygg_metal_close(void *ptr) {
    @autoreleasepool {
        (void)CFBridgingRelease(ptr);
    }
}
