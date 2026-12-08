/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * sec_bench - isolate the real cost of one SEC AEAD op on ZX279133.
 *
 * Purpose: the end-to-end hysteria2 number (84 ms/MB) mixes QUIC framing,
 * socket syscalls and the proxy protocol with the SEC path. Before rewriting
 * the shim we need to know how much of it is actually the shim.
 *
 * Variants isolate one variable at a time:
 *   v0  current shim   : 64 KiB slot rotation, memset clear, count=1
 *   v1  no clear       : same as v0 minus the memset
 *   v2  compact layout : ops packed back to back inside one 64 KiB slot
 *   v3  batch=4        : compact + ZX_SEC_IOC_SUBMIT_BATCH count=4
 *   v4  batch=16       : compact + count=16
 *   v5  batch=32       : compact + count=32
 *   v6  batch=64       : compact + count=64
 *   v7  memcpy only    : no ioctl at all, floor for the copy cost
 *
 * Payload is 1250 B (QUIC datagram) and 16384 B (TLS 1.3 record cap) so the
 * amortisation difference between the two traffic shapes is visible.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#include "zx279133_sec.h"

#define TAG_LEN 16U
#define AAD_LEN 13U
#define AAD_OFF_SZ 64U

static int g_fd = -1;
static uint8_t *g_arena;
static uint32_t g_arena_size;
static uint32_t g_slot_size;
static uint32_t g_slots;
static uint32_t g_max_batch = 1;

static uint64_t now_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int dev_open(uint32_t arena_req)
{
	struct zx_sec_arena_req areq;
	struct zx_sec_info info;
	void *map;

	g_fd = open(ZX_SEC_DEV_PATH, O_RDWR | O_CLOEXEC);
	if (g_fd < 0) {
		perror("open " ZX_SEC_DEV_PATH);
		return -1;
	}
	memset(&areq, 0, sizeof(areq));
	areq.size = arena_req;
	if (ioctl(g_fd, ZX_SEC_IOC_INIT_ARENA, &areq) < 0) {
		perror("INIT_ARENA");
		return -1;
	}
	if (ioctl(g_fd, ZX_SEC_IOC_GET_INFO, &info) < 0) {
		perror("GET_INFO");
		return -1;
	}
	map = mmap(NULL, info.arena_size, PROT_READ | PROT_WRITE, MAP_SHARED, g_fd, 0);
	if (map == MAP_FAILED) {
		perror("mmap");
		return -1;
	}
	g_arena = map;
	g_arena_size = info.arena_size;
	g_slot_size = info.slot_size ? info.slot_size : ZX_SEC_DEFAULT_SLOT_SZ;
	g_slots = g_arena_size / g_slot_size;
	g_max_batch = info.max_batch ? info.max_batch : 1;

	printf("# abi=%u queue=%u depth=%u max_batch=%u arena=%u slot=%u slots=%u alg_mask=0x%llx\n",
	       info.abi_version, info.queue_id, info.queue_depth, info.max_batch,
	       info.arena_size, g_slot_size, g_slots,
	       (unsigned long long)info.alg_mask);
	return 0;
}

static int sess_alloc(uint32_t alg, uint32_t key_len, uint32_t *out)
{
	struct zx_sec_sess_req req;

	memset(&req, 0, sizeof(req));
	req.alg = alg;
	req.key_len = key_len;
	for (uint32_t i = 0; i < key_len; i++)
		req.key[i] = (uint8_t)(i * 7 + 3);
	req.sess_id = 0xffffffffU;
	if (ioctl(g_fd, ZX_SEC_IOC_ALLOC_SESS, &req) < 0) {
		perror("ALLOC_SESS");
		return -1;
	}
	*out = req.sess_id;
	return 0;
}

/* Rotating 64 KiB slots, exactly like the shipping shim. */
static uint32_t off_rotate(uint32_t idx, uint32_t len)
{
	uint32_t base;

	(void)len;
	base = (idx % g_slots) * g_slot_size;
	return base;
}

/* Ops packed inside one slot, only advancing when the slot is exhausted. */
static uint32_t off_compact(uint32_t idx, uint32_t len)
{
	uint32_t stride = (AAD_OFF_SZ + len + TAG_LEN + 63U) & ~63U;
	uint32_t per_slot = g_slot_size / stride;
	uint32_t slot;
	uint32_t within;

	if (per_slot == 0)
		per_slot = 1;
	slot = (idx / per_slot) % g_slots;
	within = (idx % per_slot) * stride;
	return slot * g_slot_size + within;
}

struct run_cfg {
	const char *name;
	int compact;
	int clear;
	uint32_t batch;
	int memcpy_only;
};

static void run_case(const struct run_cfg *cfg, uint32_t payload_len,
		     uint32_t sess, uint32_t iters)
{
	struct zx_sec_op ops[ZX_SEC_MAX_BATCH];
	uint8_t *src;
	uint64_t t0, t1;
	double ns_op, mbps, kpps;
	uint32_t bsz = cfg->batch ? cfg->batch : 1;
	uint32_t done = 0;

	if (bsz > g_max_batch)
		bsz = g_max_batch;

	src = malloc(payload_len);
	if (src == NULL)
		return;
	memset(src, 0x5a, payload_len);

	/* Warm the pages so the first-touch fault is not charged to the run. */
	for (uint32_t i = 0; i < 64U; i++) {
		uint32_t off = cfg->compact ? off_compact(i, payload_len)
					    : off_rotate(i, payload_len);
		memcpy(g_arena + off + AAD_OFF_SZ, src,
		       payload_len < 4096U ? payload_len : 4096U);
	}

	t0 = now_ns();
	while (done < iters) {
		uint32_t n = (iters - done < bsz) ? (iters - done) : bsz;

		for (uint32_t k = 0; k < n; k++) {
			uint32_t idx = done + k;
			uint32_t off = cfg->compact ? off_compact(idx, payload_len)
						    : off_rotate(idx, payload_len);

			memset(&ops[k], 0, sizeof(ops[k]));
			ops[k].sess_id = sess;
			ops[k].dir = ZX_SEC_DIR_ENCRYPT;
			ops[k].tag_len = TAG_LEN;
			ops[k].aad_len = AAD_LEN;
			ops[k].data_off = off + AAD_OFF_SZ;
			ops[k].aad_off = off;
			ops[k].payload_len = payload_len;
			ops[k].iv[0] = (uint8_t)k;
			ops[k].iv[1] = (uint8_t)(idx >> 8);
			memcpy(g_arena + ops[k].aad_off, "quic-header!!", AAD_LEN);
			memcpy(g_arena + ops[k].data_off, src, payload_len);
		}

		if (cfg->memcpy_only) {
			/* measure the copy only: read back so it is not elided */
			uint32_t acc = 0;

			for (uint32_t k = 0; k < n; k++)
				acc += g_arena[ops[k].data_off + (k % payload_len)];
			if (acc == 0xdeadbeefU)
				fprintf(stderr, "sink\n");
		} else {
			struct zx_sec_batch batch;

			memset(&batch, 0, sizeof(batch));
			batch.ops_ptr = (uint64_t)(uintptr_t)ops;
			batch.count = n;
			if (ioctl(g_fd, ZX_SEC_IOC_SUBMIT_BATCH, &batch) < 0) {
				perror("SUBMIT_BATCH");
				free(src);
				return;
			}
			if (batch.done != n) {
				fprintf(stderr, "%s: done=%u want=%u\n", cfg->name,
					batch.done, n);
			}
			for (uint32_t k = 0; k < n; k++) {
				if (ops[k].status != 0) {
					fprintf(stderr, "%s: op status %d\n",
						cfg->name, ops[k].status);
					free(src);
					return;
				}
			}
		}

		if (cfg->clear) {
			for (uint32_t k = 0; k < n; k++)
				memset(g_arena + ops[k].aad_off, 0,
				       AAD_OFF_SZ + payload_len + TAG_LEN);
		}
		done += n;
	}
	t1 = now_ns();

	ns_op = (double)(t1 - t0) / (double)iters;
	mbps = (double)payload_len * (double)iters / (ns_op * (double)iters) * 1000.0;
	kpps = 1e6 / ns_op;

	printf("%-22s batch=%-2u pkt=%-5u ns/op=%9.0f  MB/s=%7.1f  kpps=%7.1f\n",
	       cfg->name, bsz, payload_len, ns_op, mbps, kpps);
	free(src);
}


/* ---- concurrency probe --------------------------------------------------
 * The shipping shim serialises every AEAD behind one process-global mutex.
 * Before removing it we need to know whether the driver itself already
 * serialises ioctls on one fd: if it does, dropping the user-space lock buys
 * nothing.
 */
struct targ {
	uint32_t sess;
	uint32_t iters;
	uint32_t payload_len;
	uint32_t tid;
	uint32_t nthr;
	uint64_t ns;
};

/* Each thread owns a disjoint slice of slots so the probe measures the device,
 * not two threads overwriting one another's plaintext. */
static uint32_t off_owned(uint32_t tid, uint32_t nthr, uint32_t idx)
{
	uint32_t per = g_slots / nthr;
	uint32_t slot;

	if (per == 0)
		per = 1;
	slot = tid * per + (idx % per);
	if (slot >= g_slots)
		slot = g_slots - 1;
	return slot * g_slot_size;
}

static void *worker(void *raw)
{
	struct targ *a = raw;
	struct zx_sec_op op;
	uint8_t *src = malloc(a->payload_len);
	uint64_t t0, t1;

	if (src == NULL)
		return NULL;
	memset(src, 0x33, a->payload_len);

	t0 = now_ns();
	for (uint32_t i = 0; i < a->iters; i++) {
		uint32_t off = off_owned(a->tid, a->nthr, i);

		memset(&op, 0, sizeof(op));
		op.sess_id = a->sess;
		op.dir = ZX_SEC_DIR_ENCRYPT;
		op.tag_len = TAG_LEN;
		op.aad_len = AAD_LEN;
		op.data_off = off + AAD_OFF_SZ;
		op.aad_off = off;
		op.payload_len = a->payload_len;
		op.iv[0] = (uint8_t)i;
		memcpy(g_arena + off, "quic-header!!", AAD_LEN);
		memcpy(g_arena + op.data_off, src, a->payload_len);

		struct zx_sec_batch b;

		memset(&b, 0, sizeof(b));
		b.ops_ptr = (uint64_t)(uintptr_t)&op;
		b.count = 1;
		if (ioctl(g_fd, ZX_SEC_IOC_SUBMIT_BATCH, &b) < 0)
			break;
	}
	t1 = now_ns();
	a->ns = t1 - t0;
	free(src);
	return NULL;
}

static void run_threads(uint32_t nthreads, uint32_t payload_len, uint32_t iters)
{
	pthread_t th[8];
	struct targ args[8];
	uint32_t sess[8];
	uint64_t t0, t1;
	double total_ns, kpps;

	if (nthreads > 8)
		nthreads = 8;
	for (uint32_t i = 0; i < nthreads; i++) {
		if (sess_alloc(ZX_SEC_ALG_AES_128_GCM, 16, &sess[i]) != 0)
			return;
		args[i].sess = sess[i];
		args[i].iters = iters;
		args[i].payload_len = payload_len;
		args[i].tid = i;
		args[i].nthr = nthreads;
		args[i].ns = 0;
	}
	t0 = now_ns();
	for (uint32_t i = 0; i < nthreads; i++)
		pthread_create(&th[i], NULL, worker, &args[i]);
	for (uint32_t i = 0; i < nthreads; i++)
		pthread_join(th[i], NULL);
	t1 = now_ns();
	total_ns = (double)(t1 - t0);
	kpps = (double)nthreads * (double)iters / total_ns * 1e6;
	printf("%-22s threads=%u pkt=%-5u ns/op=%9.0f  MB/s=%7.1f  kpps=%7.1f\n",
	       "J concurrent", nthreads, payload_len,
	       total_ns / ((double)nthreads * (double)iters),
	       kpps * (double)payload_len / 1000.0, kpps);
	for (uint32_t i = 0; i < nthreads; i++)
		ioctl(g_fd, ZX_SEC_IOC_FREE_SESS, &sess[i]);
}

int main(int argc, char **argv)
{
	struct zx_sec_info dummy;
	uint32_t sess = 0;
	uint32_t arena_req = ZX_SEC_DEF_ARENA_SIZE;
	uint32_t iters = 4000;
	int quick = 0;

	(void)dummy;
	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--arena") == 0 && i + 1 < argc)
			arena_req = (uint32_t)strtoul(argv[++i], NULL, 0);
		else if (strcmp(argv[i], "--iters") == 0 && i + 1 < argc)
			iters = (uint32_t)strtoul(argv[++i], NULL, 0);
		else if (strcmp(argv[i], "--quick") == 0)
			quick = 1;
	}

	if (dev_open(arena_req) != 0)
		return 1;
	if (sess_alloc(ZX_SEC_ALG_AES_128_GCM, 16, &sess) != 0)
		return 1;
	printf("# session=%u iters=%u\n", sess, iters);

	struct run_cfg cases[] = {
		{ "A current(rot,clear)", 0, 1, 1, 0 },
		{ "B rot,noclear", 0, 0, 1, 0 },
		{ "C compact,noclear", 1, 0, 1, 0 },
		{ "D compact,batch4", 1, 0, 4, 0 },
		{ "E compact,batch8", 1, 0, 8, 0 },
		{ "F compact,batch16", 1, 0, 16, 0 },
		{ "G compact,batch32", 1, 0, 32, 0 },
		{ "H compact,batch64", 1, 0, 64, 0 },
		{ "I memcpy only", 1, 0, 16, 1 },
	};

	for (int p = 0; p < 2; p++) {
		uint32_t len = p == 0 ? 1250U : 16384U;
		uint32_t n = quick ? iters / 4 : iters;

		printf("\n## payload=%u\n", len);
		for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
			run_case(&cases[i], len, sess, n);
	}

	printf("\n## concurrency (single-op submit, 1250 B)\n");
	for (uint32_t t = 1; t <= 4; t *= 2)
		run_threads(t, 1250U, quick ? iters / 8 : iters / 4);

	ioctl(g_fd, ZX_SEC_IOC_FREE_SESS, &sess);
	return 0;
}
