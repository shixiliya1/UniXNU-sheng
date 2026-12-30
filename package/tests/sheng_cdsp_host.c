/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Exercise the sheng wire format and SMMU allocator with synthetic host memory. */
#include "../BaldurCdsp/BaldurCdspAbi.h"
#include "../BaldurCdsp/BaldurCdspMmu.h"
#include "../BaldurCdsp/BaldurCdspProto.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

#ifdef NDEBUG
#error "The CDSP host checks require assertions"
#endif

_Static_assert(sizeof(struct baldur_fastrpc_msg) == 40, "FastRPC message size");
_Static_assert(BALDUR_CDSP_MAX_ARGS == BALDUR_FRPC_MAX_BUFS, "client argument limit");

static void test_wire(void) {
    static _Alignas(8) uint8_t arena[BALDUR_CDSP_SLOT_SIZE];
    const uint32_t base = BALDUR_CDSP_ARENA_IOVA_BASE;
    const uint32_t dma = BALDUR_CDSP_DYN_IOVA_BASE;
    const uint32_t sc = BALDUR_FRPC_SCALARS_MAKE(3, 2, 1);
    const uint32_t input = 0xa001cafe;
    uint32_t output = 0;
    struct baldur_cdsp_karg args[] = {
        {(void *)&input, sizeof(input), false, 0, 0},
        {NULL, 1536, true, dma, 4096},
        {&output, sizeof(output), false, 0, 0},
    };
    struct baldur_cdsp_invoke_plan plan;
    memset(arena, 0xa5, sizeof(arena));
    assert(!baldur_cdsp_prepare_invoke(arena, base, sizeof(arena), 1, 1, 7, 42, 17,
                                       sc, args, 3, &plan));
    assert(plan.msg.ctx == baldur_cdsp_make_ctx(42, 1, 1));
    assert(plan.msg.addr == (UINT64_C(1) << 32 | base) && plan.msg.size == 4096);
    assert(plan.msg.pid == 7 && plan.msg.tid == 7 && plan.msg.sc == sc);
    assert(plan.arg_arena_off[0] == BALDUR_FRPC_ARGS_OFF && !plan.arg_arena_off[1]);
    assert(plan.arg_arena_off[2] == BALDUR_FRPC_ARGS_OFF + 4096);
    assert(!memcmp(arena + plan.arg_arena_off[0], &input, sizeof(input)));
    struct baldur_fastrpc_remote_buf buf[3];
    struct baldur_fastrpc_phy_page pages[3];
    memcpy(buf, arena, sizeof(buf));
    const size_t off = sizeof(buf) + 3 * sizeof(struct baldur_fastrpc_invoke_buf);
    memcpy(pages, arena + off, sizeof(pages));
    assert(buf[1].pv == dma && buf[1].len == 1536);
    assert(pages[1].addr == (UINT64_C(1) << 32 | dma) && pages[1].size == 4096);
    for (size_t i = off + sizeof(pages); i < BALDUR_FRPC_META_PAGE_SZ; ++i) assert(!arena[i]);
    const uint32_t result = 0xdecaf;
    memcpy(arena + plan.arg_arena_off[2], &result, sizeof(result));
    baldur_cdsp_complete_invoke(arena, &plan, sc, args, 3);
    assert(output == result);
    uint8_t reply[24] = {0};
    struct baldur_fastrpc_rsp rsp;
    memcpy(reply, &plan.msg.ctx, sizeof(plan.msg.ctx));
    assert(!baldur_cdsp_parse_rsp(reply, 12, &rsp) && baldur_cdsp_ctx_matches(rsp.ctx, plan.msg.ctx));
    reply[12] = 1;
    reply[20] = 2;
    assert(!baldur_cdsp_parse_rsp(reply, sizeof(reply), &rsp) && rsp.is_early_wakeup);
    assert(baldur_cdsp_parse_rsp(reply, 11, &rsp));
    assert(baldur_cdsp_prepare_invoke(arena, base, sizeof(arena), 1, 1, 7, 42, 17,
                                      sc, args, 2, &plan));
    assert(baldur_cdsp_carveout_in_bounds(0x9c900000, 0x02000000, 0x9c900000, 0x02000000));
    assert(!baldur_cdsp_carveout_in_bounds(0x9e900000, 1, 0x9c900000, 0x02000000));
}

struct fixture {
    uint64_t page[3][512];
    unsigned allocated, freed, syncs;
    bool fail_sync;
};

static bool alloc_page(void *ctx, uint64_t **va, uint64_t *pa, void **handle) {
    struct fixture *f = ctx;
    assert(f->allocated < 3);
    *handle = *va = f->page[f->allocated++];
    *pa = 0x200000U + f->allocated * 4096U;
    return true;
}

static void free_page(void *ctx, void *handle) {
    struct fixture *f = ctx;
    assert(handle && f->freed < f->allocated);
    ++f->freed;
}

static bool sync_tlb(void *ctx) {
    struct fixture *f = ctx;
    ++f->syncs;
    return !f->fail_sync;
}

static void test_dma(void) {
    static struct baldur_cdsp_mmu m;
    static uint64_t l1[512], l2[512], pages[1024];
    struct fixture f = {0};
    const struct baldur_cdsp_mmu_ops ops = {&f, alloc_page, free_page, NULL, sync_tlb};
    for (unsigned i = 0; i < 1024; ++i) pages[i] = UINT64_C(0x100000000) + i * 4096U;
    assert(baldur_cdsp_mmu_init(&m, &ops, l1, l2));
    uint32_t first = baldur_cdsp_mmu_map_pages(&m, pages, 1024);
    assert(first == BALDUR_CDSP_DYN_IOVA_BASE && first >= BALDUR_CDSP_ARENA_IOVA_BASE + BALDUR_CDSP_ARENA_IOVA_SIZE);
    assert(m.active_pages == 1024 && m.active_maps == 1 && f.allocated == 2);
    uint32_t second = baldur_cdsp_mmu_map_input(&m, pages, 1);
    assert(second == first + 1025 * 4096U);
    assert(!f.page[2][0]);  /* the gap between the two mappings */
    const uint64_t ro_xn = (UINT64_C(1) << 7) | (UINT64_C(3) << 53);
    assert((f.page[2][1] & ro_xn) == ro_xn);
    assert(baldur_cdsp_mmu_unmap(&m, first));
    assert(!baldur_cdsp_mmu_unmap(&m, first));
    assert(m.active_pages == 1 && m.active_maps == 1 && f.freed == 2);
    baldur_cdsp_mmu_teardown(&m);
    assert(!m.active_maps && !m.active_pages && f.freed == f.allocated && f.syncs >= 4);

    /* Failed TLB completion must prevent reuse of the affected mapping. */
    f = (struct fixture){0};
    assert(baldur_cdsp_mmu_init(&m, &ops, l1, l2));
    first = baldur_cdsp_mmu_map_pages(&m, pages, 1);
    assert(first != 0);
    f.fail_sync = true;
    assert(!baldur_cdsp_mmu_unmap(&m, first) && m.sync_failed);
    assert(!baldur_cdsp_mmu_map_pages(&m, pages, 1) && !f.freed);
}

int main(void) {
    test_wire();
    test_dma();
    puts("PASS sheng CDSP v73 FastRPC, 4 MiB DMA, read-only input and TLB synchronization");
    return 0;
}
