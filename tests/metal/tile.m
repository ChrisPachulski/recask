// Offscreen Metal: pass 1 writes integer and float attachments, pass 2 reads them through [[color(n)]] fragment inputs, which only
// Apple GPUs do in hardware. Prints the bytes read back at four pixels per case. No window.
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
enum { W = 16, H = 8 };
static NSString *const SRC = @""
"#include <metal_stdlib>\nusing namespace metal;\n"
"struct V { float4 at [[position]]; };\n"
"vertex V full(uint i [[vertex_id]]) { V v; v.at = float4(i == 1 ? 3 : -1, i == 2 ? 3 : -1, 0, 1); return v; }\n"
"struct Made { uint4 a [[color(0)]]; uint b [[color(1)]]; float4 c [[color(2)]]; };\n"
"fragment Made make(V v [[stage_in]]) { uint2 p = uint2(v.at.xy); return {uint4(0), 1000 * p.y + p.x, float4(p.x / 255.0, p.y / 255.0, 0, 1)}; }\n"
"struct Shader { struct Tile { uint seen [[color(1)]] [[raster_order_group(0)]]; /* } */ float4 shade [[color(2)]]; }; };\n"
"struct Out { uint4 a [[color(0)]]; };\n"
"fragment Out member(\n  bool front [[front_facing]], // , (\n  Shader::Tile tile,\n  constant uint *add [[buffer(3)]])\n"
"{ return {uint4(tile.seen + *add, uint(tile.shade.x * 255 + 0.5), uint(tile.shade.y * 255 + 0.5), front ? 1 : 2)}; }\n"
"fragment Out direct(V v [[stage_in]], uint seen [[color(1)]]) { return {uint4(seen, uint(v.at.x), 7, 7)}; }\n"
"fragment Out plain(V v [[stage_in]]) { return {uint4(5, uint(v.at.x), uint(v.at.y), 5)}; }\n";
static id<MTLDevice> dev; static id<MTLCommandQueue> queue; static id<MTLTexture> A, B, C;
static id<MTLTexture> tex(MTLPixelFormat f, bool array) {
  MTLTextureDescriptor *d = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:f width:W height:H mipmapped:NO];
  if (array) { d.textureType = MTLTextureType2DArray; d.arrayLength = 3; }
  d.usage = MTLTextureUsageRenderTarget | MTLTextureUsageShaderRead; d.storageMode = MTLStorageModePrivate;
  return [dev newTextureWithDescriptor:d];
}
static id<MTLRenderPipelineState> pipe_of(id<MTLLibrary> lib, NSString *frag, int how) {
  MTLRenderPipelineDescriptor *d = [MTLRenderPipelineDescriptor new];
  d.vertexFunction = [lib newFunctionWithName:@"full"]; d.fragmentFunction = [lib newFunctionWithName:frag];
  d.colorAttachments[0].pixelFormat = A.pixelFormat; d.colorAttachments[1].pixelFormat = B.pixelFormat; d.colorAttachments[2].pixelFormat = C.pixelFormat;
  if (![frag isEqual:@"make"]) d.colorAttachments[1].writeMask = d.colorAttachments[2].writeMask = MTLColorWriteMaskNone;
  __block id<MTLRenderPipelineState> p = nil; __block NSError *e = nil;
  if (how == 0) p = [dev newRenderPipelineStateWithDescriptor:d error:&e];
  else if (how == 1) p = [dev newRenderPipelineStateWithDescriptor:d options:MTLPipelineOptionNone reflection:nil error:&e];
  else {
    dispatch_semaphore_t s = dispatch_semaphore_create(0);
    if (how == 2) [dev newRenderPipelineStateWithDescriptor:d completionHandler:^(id<MTLRenderPipelineState> q, NSError *x) { p = q; e = x; dispatch_semaphore_signal(s); }];
    else [dev newRenderPipelineStateWithDescriptor:d options:MTLPipelineOptionNone completionHandler:^(id<MTLRenderPipelineState> q, MTLRenderPipelineReflection *r, NSError *x) { p = q; e = x; dispatch_semaphore_signal(s); }];
    dispatch_semaphore_wait(s, DISPATCH_TIME_FOREVER);
  }
  if (!p) { printf("pipeline %s: %s\n", frag.UTF8String, e.localizedDescription.UTF8String); exit(2); }
  return p;
}
static MTLRenderPassDescriptor *pass(int slice, MTLLoadAction load) {
  MTLRenderPassDescriptor *p = [MTLRenderPassDescriptor renderPassDescriptor]; id<MTLTexture> t[] = {A, B, C};
  for (int i = 0; i < 3; i++) {
    p.colorAttachments[i].texture = t[i]; p.colorAttachments[i].loadAction = load; p.colorAttachments[i].storeAction = MTLStoreActionStore;
    if (t[i].textureType == MTLTextureType2DArray) p.colorAttachments[i].slice = slice;
  }
  return p;
}
static void draw(id<MTLCommandBuffer> cb, int slice, MTLLoadAction load, id<MTLRenderPipelineState> p, unsigned add) {
  id<MTLRenderCommandEncoder> e = [cb renderCommandEncoderWithDescriptor:pass(slice, load)];
  [e setRenderPipelineState:p]; [e setFragmentBytes:&add length:sizeof add atIndex:3];
  [e drawPrimitives:MTLPrimitiveTypeTriangle vertexStart:0 vertexCount:3]; [e endEncoding];
}
static void run(const char *name, id<MTLLibrary> lib, NSString *frag, bool array, int slice, int how) {
  A = tex(MTLPixelFormatRGBA32Uint, false); B = tex(MTLPixelFormatR32Uint, array); C = tex(MTLPixelFormatRGBA8Unorm, array);
  id<MTLBuffer> out = [dev newBufferWithLength:W * H * 16 options:MTLResourceStorageModeShared];
  id<MTLCommandBuffer> cb = [queue commandBuffer];
  if (slice) draw(cb, 0, MTLLoadActionClear, pipe_of(lib, @"plain", 0), 0);   // the layer that must not be read stays zero
  draw(cb, slice, MTLLoadActionClear, pipe_of(lib, @"make", 0), 0);
  draw(cb, slice, MTLLoadActionLoad, pipe_of(lib, frag, how), 40000);
  id<MTLBlitCommandEncoder> b = [cb blitCommandEncoder];
  [b copyFromTexture:A sourceSlice:0 sourceLevel:0 sourceOrigin:MTLOriginMake(0, 0, 0) sourceSize:MTLSizeMake(W, H, 1) toBuffer:out destinationOffset:0
      destinationBytesPerRow:W * 16 destinationBytesPerImage:W * H * 16];
  [b endEncoding]; [cb commit]; [cb waitUntilCompleted];
  if (cb.error) { printf("%s: %s\n", name, cb.error.localizedDescription.UTF8String); exit(3); }
  printf("%s", name);
  for (int k = 0; k < 4; k++) { int x = k * 5, y = k * 2 + 1; const unsigned *v = (const unsigned *)out.contents + (y * W + x) * 4; printf(" | %u %u %u %u", v[0], v[1], v[2], v[3]); }
  printf("\n");
}
int main(int argc, char **argv) {
  @autoreleasepool {
    dev = argc > 1 ? MTLCopyAllDevices().firstObject : MTLCreateSystemDefaultDevice();
    if (!dev) { printf("no device\n"); return 4; }
    queue = [dev newCommandQueue];
    NSError *e = nil; id<MTLLibrary> lib = [dev newLibraryWithSource:SRC options:nil error:&e];
    if (!lib) { printf("library: %s\n", e.localizedDescription.UTF8String); return 1; }
    __block id<MTLLibrary> later = nil; dispatch_semaphore_t s = dispatch_semaphore_create(0);
    [dev newLibraryWithSource:SRC options:nil completionHandler:^(id<MTLLibrary> l, NSError *x) { later = l; dispatch_semaphore_signal(s); }];
    dispatch_semaphore_wait(s, DISPATCH_TIME_FOREVER);
    run("member", lib, @"member", false, 0, 0);
    run("member-reflection", lib, @"member", false, 0, 1);
    run("member-later", later, @"member", false, 0, 2);
    run("member-slice", lib, @"member", true, 2, 3);
    run("direct", lib, @"direct", false, 0, 0);
    run("plain", lib, @"plain", false, 0, 0);
  }
  return 0;
}
