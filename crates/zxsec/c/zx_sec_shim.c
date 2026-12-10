/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Bridge from Concord's TLS record / QUIC packet AEAD to the ZX279133 BTTL SEC
 * userspace zero-copy device.
 *
 * Measured on ZX279133 (ImmortalWrt 25.12, PD0 mux, 1020 depth, 1250 B op):
 *
 *   one ioctl per op, 64 KiB slot rotation, scrub after each op   13986 ns/op
 *   same, scrub removed                                           12733 ns/op
 *   same, scrubbed, but 4 threads submit concurrently              6998 ns/op
 *   batched 64 ops per ioctl (not reachable from this layer)        5883 ns/op
 *   payload memcpy alone                                            1215 ns/op
 *
 * Two conclusions drove this file.
 *
 * 1. The copies are not the cost. Two memcpys plus the scrub are ~1.3 us of a
 *    12.7 us op; the device plus one synchronous ioctl are the rest. Dropping
 *    the copies outright would buy about a tenth, so the scrub goes -- it is
 *    the only one that can be removed without moving the buffers elsewhere --
 *    and the two that carry real data stay.
 *
 * 2. The process-global mutex is the cost, but only under load. The driver
 *    accepts concurrent submitters: 4 threads reach 1.93x with no user-space
 *    lock, held back by the single PD0 queue rather than by its own
 *    serialisation. The old single mutex put every connection on the box
 *    behind one op at a time, so a house full of clients queued behind each
 *    other while the hardware sat idle between their packets.
 *
 * So the arena is split into disjoint lanes, each with its own lock and bump
 * cursor. A thread sticks to one lane, two lanes never share bytes, and the
 * ioctl stays inside the lane lock because the region it describes must not be
 * rewritten while the device is reading it.
 *
 * 3. What the lanes cannot fix is the syscall itself, and the 1.4 KB packets
 *    that QUIC and TLS1.3 hand down are far too small to amortise it. Two
 *    things from zte/mihomo-zte's go-zx279133-sec close that gap without
 *    changing the lane layout:
 *
 *    - ZX_SEC_IOC_SUBMIT_ONE (0x06) submits one descriptor with a single
 *      copy_from_user and a 4-byte status put_user, instead of the batch
 *      header plus the descriptor array. Kernels that predate the command
 *      answer ENOTTY once, and the batch path stays, so older firmware is
 *      unaffected.
 *    - A zero-delay Leader/Follower micro-batcher over the whole device: when
 *      no ioctl is in flight the arriving thread runs immediately as the
 *      leader (no timer, no added latency); threads that arrive while the
 *      leader is inside the kernel queue up and are submitted together as one
 *      batch when it returns. The lanes already guarantee that no two callers
 *      share arena bytes, so only descriptors have to be coalesced.
 *
 * Both are observable through zxsec_get_stats() and switchable at runtime:
 * CONCORD_ZXSEC_BATCH=0 forces one ioctl per op, CONCORD_ZXSEC_MIN_BYTES sets
 * the smallest payload worth a device round trip (0 keeps every packet on SEC).
 */
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#include "zx279133_sec.h"

/* Replacing the global mutex. More lanes than cores is pointless: the device
 * has one PD0 queue and 4 threads already reach its parallelism ceiling. */
#define ZXSEC_MAX_LANES 8U
#define ZXSEC_ARENA_REQUEST (2U * 1024U * 1024U)
/* 256 MiB class routers (F7005MV3 and friends) cannot spare a 2 MiB WC map. */
#define ZXSEC_LOWMEM_ARENA_REQUEST (512U * 1024U)
#define ZXSEC_LOWMEM_THRESHOLD_KB (384U * 1024U)
#define ZXSEC_TAG_LEN 16U
/* The device accepts AAD 0..128, so the reserve must cover the whole window or
 * a long QUIC header (Retry token) overwrites its own AAD tail. */
#define ZXSEC_AAD_RESERVE 128U
#define ZXSEC_OP_ALIGN 64U
#define ZXSEC_BATCH_MAX 64U
/* A follower spins this long before sleeping on the condvar. The device answers
 * in a few microseconds, so most of the time the futex round trip costs more
 * than the wait it would save; `go-zx279133-sec` uses the same window.
 * CONCORD_ZXSEC_SPIN_US overrides it, and 0 restores a pure condvar wait. */
#define ZXSEC_SPIN_US_DEFAULT 15U

/* Payloads below this are cheaper in software than in a device round trip. The
 * PD0 1Q-Mux queue has the higher setup cost, so it takes the larger window. */
#define ZXSEC_MIN_BYTES_SINGLE_QUEUE 512U
#define ZXSEC_MIN_BYTES_MULTI_QUEUE 256U

/* Off by default: the scrub costs ~9% of every op, and the arena is a private
 * mapping of this process. CONCORD_ZXSEC_SCRUB=1 restores it. */
#define ZXSEC_SCRUB_DEFAULT 0

struct zxsec_lane {
	pthread_mutex_t lock;
	/* Byte offset inside this lane where the next op starts. Only touched
	 * while `lock` is held. */
	uint32_t cursor;
};

/* One queued submission. Lives on the waiting thread's stack, so it cannot be
 * pooled; only the descriptor and the completion flag travel through here. */
struct zxsec_req {
	struct zx_sec_op op;
	int rc;
	bool done;
	struct zxsec_req *next;
};

struct zxsec_batcher {
	pthread_mutex_t mu;
	pthread_cond_t cv;
	bool inflight;
	bool enabled;
	struct zxsec_req *head;
	struct zxsec_req *tail;
	uint64_t ioctls;
	uint64_t ops;
	uint64_t coal_batches;
	uint64_t coal_ops;
	uint64_t max_batch;
};

struct zxsec_state {
	int fd;
	uint8_t *arena;
	struct zx_sec_info info;
	uint32_t lanes;
	uint32_t lane_bytes;
	struct zxsec_lane lane[ZXSEC_MAX_LANES];
	struct zxsec_batcher batch;
	bool scrub;
	bool ready;
	bool no_submit_one;
	uint32_t min_bytes;
	uint32_t spin_us;
	uint64_t submit_one_ok;
	uint64_t submit_one_fallback;
	int rc;
};

/* Exposed to Rust; layout is mirrored in src/lib.rs. */
struct zxsec_stats {
	uint64_t submit_one_ok;
	uint64_t submit_one_fallback;
	uint64_t batch_ioctls;
	uint64_t batch_ops;
	uint64_t coalesced_batches;
	uint64_t coalesced_ops;
	uint64_t max_batch;
	uint32_t lanes;
	uint32_t min_bytes;
	uint32_t batching;
	uint32_t _pad;
};

static struct zxsec_state g_zxsec;
static pthread_once_t g_once = PTHREAD_ONCE_INIT;
static uint32_t g_lane_rr;

static uint32_t round_up(uint32_t value, uint32_t align)
{
	return (value + align - 1U) & ~(align - 1U);
}

/* Sticky per thread: the first call claims a lane, later calls reuse it, so a
 * worker never fights its own past self for the same arena bytes. */
static uint32_t zxsec_lane_index(void)
{
	static __thread int cached = -1;

	if (cached < 0) {
		uint32_t n = __atomic_fetch_add(&g_lane_rr, 1U, __ATOMIC_RELAXED);

		cached = (int)(n % g_zxsec.lanes);
	}
	return (uint32_t)cached;
}

/* The kernel clamps this to ZX_SEC_MAX_ARENA_SIZE, but asking for 2 MiB on a
 * 256 MiB box is still a wasted Write-Combining mapping. */
static uint32_t zxsec_arena_request(void)
{
	FILE *f = fopen("/proc/meminfo", "r");
	char line[128];
	unsigned long kb = 0;
	uint32_t size = ZXSEC_ARENA_REQUEST;

	if (f == NULL)
		return size;
	while (fgets(line, sizeof(line), f) != NULL) {
		if (sscanf(line, "MemTotal: %lu kB", &kb) == 1)
			break;
	}
	fclose(f);
	if (kb > 0 && kb < ZXSEC_LOWMEM_THRESHOLD_KB)
		size = ZXSEC_LOWMEM_ARENA_REQUEST;
	return size;
}

static uint32_t zxsec_min_bytes_from_env(void)
{
	const char *env = getenv("CONCORD_ZXSEC_MIN_BYTES");

	if (env != NULL) {
		char *end = NULL;
		unsigned long value = strtoul(env, &end, 10);

		if (end != env && *end == '\0')
			return (uint32_t)value;
	}
	return (g_zxsec.info.queue_id == 0) ? ZXSEC_MIN_BYTES_SINGLE_QUEUE
					    : ZXSEC_MIN_BYTES_MULTI_QUEUE;
}

static uint32_t zxsec_spin_us_from_env(void)
{
	const char *env = getenv("CONCORD_ZXSEC_SPIN_US");

	if (env != NULL) {
		char *end = NULL;
		unsigned long value = strtoul(env, &end, 10);

		if (end != env && *end == '\0')
			return (uint32_t)value;
	}
	return ZXSEC_SPIN_US_DEFAULT;
}

static void zxsec_init_once(void)
{
	struct zx_sec_arena_req areq;
	const char *disable;
	const char *scrub;
	const char *batch;
	void *map;
	uint32_t i;
	int rc;

	memset(&g_zxsec, 0, sizeof(g_zxsec));
	g_zxsec.fd = -1;
	g_zxsec.rc = -ENODEV;

	disable = getenv("CONCORD_ZXSEC");
	if (disable != NULL && strcmp(disable, "0") == 0) {
		g_zxsec.rc = -EOPNOTSUPP;
		return;
	}
	scrub = getenv("CONCORD_ZXSEC_SCRUB");
	g_zxsec.scrub = (scrub != NULL && strcmp(scrub, "0") != 0)
				? true
				: (ZXSEC_SCRUB_DEFAULT != 0);

	g_zxsec.fd = open(ZX_SEC_DEV_PATH, O_RDWR | O_CLOEXEC);
	if (g_zxsec.fd < 0) {
		g_zxsec.rc = -errno;
		return;
	}

	memset(&areq, 0, sizeof(areq));
	areq.size = zxsec_arena_request();
	if (ioctl(g_zxsec.fd, ZX_SEC_IOC_INIT_ARENA, &areq) < 0) {
		g_zxsec.rc = -errno;
		goto fail;
	}
	if (ioctl(g_zxsec.fd, ZX_SEC_IOC_GET_INFO, &g_zxsec.info) < 0) {
		g_zxsec.rc = -errno;
		goto fail;
	}
	if (g_zxsec.info.abi_version != ZX_SEC_ABI_VERSION ||
	    g_zxsec.info.arena_size < ZX_SEC_MIN_ARENA_SIZE ||
	    !(g_zxsec.info.alg_mask & ZX_SEC_ALG_BIT(ZX_SEC_ALG_AES_128_GCM)) ||
	    !(g_zxsec.info.alg_mask & ZX_SEC_ALG_BIT(ZX_SEC_ALG_AES_256_GCM))) {
		g_zxsec.rc = -EPROTO;
		goto fail;
	}

	map = mmap(NULL, g_zxsec.info.arena_size, PROT_READ | PROT_WRITE,
		   MAP_SHARED, g_zxsec.fd, 0);
	if (map == MAP_FAILED) {
		g_zxsec.rc = -errno;
		goto fail;
	}
	g_zxsec.arena = (uint8_t *)map;

	/* One lane per core would oversubscribe a single PD0 queue; the cap sits
	 * at 8. A lane must still fit the largest op plus AAD and tag. */
	g_zxsec.lanes = ZXSEC_MAX_LANES;
	if (g_zxsec.lanes > g_zxsec.info.arena_size / (ZX_SEC_MAX_DATA_LEN + 4096U))
		g_zxsec.lanes = g_zxsec.info.arena_size / (ZX_SEC_MAX_DATA_LEN + 4096U);
	if (g_zxsec.lanes == 0)
		g_zxsec.lanes = 1;
	g_zxsec.lane_bytes = (g_zxsec.info.arena_size / g_zxsec.lanes) &
			     ~(ZXSEC_OP_ALIGN - 1U);

	for (i = 0; i < g_zxsec.lanes; i++) {
		rc = pthread_mutex_init(&g_zxsec.lane[i].lock, NULL);
		if (rc != 0) {
			g_zxsec.rc = -rc;
			goto fail;
		}
		g_zxsec.lane[i].cursor = 0;
	}

	/* Micro-batching is on by default; CONCORD_ZXSEC_BATCH=0 keeps the
	 * one-ioctl-per-op path for A/B measurements. */
	batch = getenv("CONCORD_ZXSEC_BATCH");
	g_zxsec.batch.enabled = !(batch != NULL && strcmp(batch, "0") == 0);
	if (g_zxsec.batch.enabled) {
		rc = pthread_mutex_init(&g_zxsec.batch.mu, NULL);
		if (rc != 0) {
			g_zxsec.rc = -rc;
			goto fail;
		}
		rc = pthread_cond_init(&g_zxsec.batch.cv, NULL);
		if (rc != 0) {
			pthread_mutex_destroy(&g_zxsec.batch.mu);
			g_zxsec.rc = -rc;
			goto fail;
		}
	}

	g_zxsec.min_bytes = zxsec_min_bytes_from_env();
	g_zxsec.spin_us = zxsec_spin_us_from_env();
	g_zxsec.ready = true;
	g_zxsec.rc = 0;
	return;

fail:
	if (g_zxsec.fd >= 0) {
		close(g_zxsec.fd);
		g_zxsec.fd = -1;
	}
}

int zxsec_global_init(void)
{
	pthread_once(&g_once, zxsec_init_once);
	return g_zxsec.rc;
}

/* Reserves `need` aligned bytes in lane `index` and returns the arena offset.
 * Caller holds the lane lock; the region is private until that lock is
 * released, because every op here is driven synchronously to completion. */
static uint32_t lane_reserve(uint32_t index, uint32_t need)
{
	struct zxsec_lane *lane = &g_zxsec.lane[index];
	uint32_t off = round_up(lane->cursor, ZXSEC_OP_ALIGN);

	if (off + need > g_zxsec.lane_bytes) {
		off = 0;
		lane->cursor = 0;
	}
	lane->cursor = off + need;
	return index * g_zxsec.lane_bytes + off;
}

/* 0x06 fastpath: one descriptor, one status word, no batch header. Kernels
 * that predate the command answer ENOTTY and the caller keeps SUBMIT_BATCH. */
static int zxsec_submit_one_ioctl(struct zx_sec_op *op)
{
	int rc;

	if (g_zxsec.no_submit_one)
		return -ENOTTY;
	if (ioctl(g_zxsec.fd, ZX_SEC_IOC_SUBMIT_ONE, op) < 0) {
		rc = -errno;
		if (rc == -ENOTTY) {
			g_zxsec.no_submit_one = true;
			__atomic_fetch_add(&g_zxsec.submit_one_fallback, 1ULL,
					   __ATOMIC_RELAXED);
		}
		return rc;
	}
	__atomic_fetch_add(&g_zxsec.submit_one_ok, 1ULL, __ATOMIC_RELAXED);
	return op->status;
}

static int zxsec_submit_batch_ioctl(struct zx_sec_op *ops, uint32_t count)
{
	struct zx_sec_batch batch;
	uint32_t i;
	int rc;

	if (count == 1) {
		rc = zxsec_submit_one_ioctl(&ops[0]);
		if (rc != -ENOTTY)
			return rc;
	}

	memset(&batch, 0, sizeof(batch));
	batch.ops_ptr = (uint64_t)(uintptr_t)ops;
	batch.count = count;
	if (ioctl(g_zxsec.fd, ZX_SEC_IOC_SUBMIT_BATCH, &batch) < 0) {
		rc = -errno;
		for (i = 0; i < count; i++)
			ops[i].status = rc;
		return rc;
	}
	if (batch.done != count) {
		for (i = 0; i < count; i++)
			ops[i].status = -EIO;
		return -EIO;
	}
	/* Per-op status is what matters; one bad tag must not fail neighbours. */
	return 0;
}

/* Leader: submits its own op alone, then drains everything that arrived while
 * the device was busy as one batch per round. Leadership is released only when
 * the queue is empty, always under the batcher lock, so an arriving thread
 * either joins this drain or becomes the next leader -- never a lost wakeup. */
static int zxsec_submit_leader(struct zx_sec_op *first)
{
	struct zxsec_batcher *b = &g_zxsec.batch;
	int first_rc = zxsec_submit_batch_ioctl(first, 1);

	pthread_mutex_lock(&b->mu);
	for (;;) {
		struct zx_sec_op ops[ZXSEC_BATCH_MAX];
		struct zxsec_req *reqs[ZXSEC_BATCH_MAX];
		uint32_t n = 0;
		uint32_t i;

		while (n < ZXSEC_BATCH_MAX && b->head != NULL) {
			struct zxsec_req *req = b->head;

			b->head = req->next;
			if (b->head == NULL)
				b->tail = NULL;
			reqs[n] = req;
			ops[n] = req->op;
			n++;
		}
		if (n == 0) {
			b->inflight = false;
			pthread_mutex_unlock(&b->mu);
			break;
		}

		__atomic_fetch_add(&b->ioctls, 1ULL, __ATOMIC_RELAXED);
		__atomic_fetch_add(&b->ops, (uint64_t)n, __ATOMIC_RELAXED);
		if (n > 1) {
			uint64_t max;

			__atomic_fetch_add(&b->coal_batches, 1ULL, __ATOMIC_RELAXED);
			__atomic_fetch_add(&b->coal_ops, (uint64_t)n, __ATOMIC_RELAXED);
			max = __atomic_load_n(&b->max_batch, __ATOMIC_RELAXED);
			while ((uint64_t)n > max &&
			       !__atomic_compare_exchange_n(&b->max_batch, &max,
							    (uint64_t)n, false,
							    __ATOMIC_RELAXED,
							    __ATOMIC_RELAXED)) {
			}
		}

		pthread_mutex_unlock(&b->mu);
		(void)zxsec_submit_batch_ioctl(ops, n);
		pthread_mutex_lock(&b->mu);

		for (i = 0; i < n; i++) {
			reqs[i]->op = ops[i];
			reqs[i]->rc = ops[i].status;
			__atomic_store_n(&reqs[i]->done, true, __ATOMIC_RELEASE);
		}
		pthread_cond_broadcast(&b->cv);
	}
	return first_rc;
}

/* A hint that this is a spin, not a wait: cheap enough to run in a 15 us loop
 * and portable across the targets this bridge is compiled for. */
#if defined(__aarch64__) || defined(__arm__)
#define ZXSEC_CPU_RELAX() __asm__ __volatile__("yield" ::: "memory")
#elif defined(__x86_64__) || defined(__i386__)
#define ZXSEC_CPU_RELAX() __asm__ __volatile__("pause" ::: "memory")
#else
#define ZXSEC_CPU_RELAX() __asm__ __volatile__("" ::: "memory")
#endif

/* Short spin before the futex: the device answers in a few microseconds, so a
 * follower that sleeps immediately pays a wakeup and a reschedule for a wait it
 * could have covered by yielding. Returns true when the op completed. */
static bool zxsec_spin_for_done(struct zxsec_req *req)
{
	struct timespec start, now;

	if (g_zxsec.spin_us == 0)
		return false;
	clock_gettime(CLOCK_MONOTONIC, &start);
	for (;;) {
		long elapsed_us;

		if (__atomic_load_n(&req->done, __ATOMIC_ACQUIRE))
			return true;
		clock_gettime(CLOCK_MONOTONIC, &now);
		elapsed_us = (long)(now.tv_sec - start.tv_sec) * 1000000L +
			     (long)(now.tv_nsec - start.tv_nsec) / 1000L;
		if (elapsed_us >= (long)g_zxsec.spin_us)
			return false;
		ZXSEC_CPU_RELAX();
	}
}

/* Everything submitted here already lives in a private lane region, so
 * coalescing only ever moves 64-byte descriptors. */
static int zxsec_submit(struct zx_sec_op *op)
{
	struct zxsec_batcher *b = &g_zxsec.batch;
	struct zxsec_req req;

	if (!b->enabled)
		return zxsec_submit_batch_ioctl(op, 1);

	pthread_mutex_lock(&b->mu);
	if (!b->inflight) {
		b->inflight = true;
		pthread_mutex_unlock(&b->mu);
		return zxsec_submit_leader(op);
	}

	memset(&req, 0, sizeof(req));
	req.op = *op;
	req.next = NULL;
	if (b->tail != NULL)
		b->tail->next = &req;
	else
		b->head = &req;
	b->tail = &req;
	pthread_mutex_unlock(&b->mu);

	/* The mutex is not held here on purpose: the leader needs it to drain, and
	 * the op/rc writes it makes are published by the release store on `done`. */
	if (zxsec_spin_for_done(&req)) {
		*op = req.op;
		return req.rc;
	}

	pthread_mutex_lock(&b->mu);
	while (!__atomic_load_n(&req.done, __ATOMIC_ACQUIRE))
		pthread_cond_wait(&b->cv, &b->mu);
	pthread_mutex_unlock(&b->mu);

	*op = req.op;
	return req.rc;
}

int zxsec_sess_alloc(uint32_t alg, const uint8_t *key, uint32_t key_len,
		     uint32_t *out_sess)
{
	struct zx_sec_sess_req req;
	int rc;

	if (out_sess == NULL || key == NULL)
		return -EINVAL;
	if (alg != ZX_SEC_ALG_AES_128_GCM && alg != ZX_SEC_ALG_AES_256_GCM)
		return -EINVAL;
	if ((alg == ZX_SEC_ALG_AES_128_GCM && key_len != 16) ||
	    (alg == ZX_SEC_ALG_AES_256_GCM && key_len != 32))
		return -EINVAL;

	rc = zxsec_global_init();
	if (rc != 0)
		return rc;

	/* Session allocation happens once per key and the driver guards its own
	 * table, so it needs no lane. */
	memset(&req, 0, sizeof(req));
	req.alg = alg;
	req.key_len = key_len;
	memcpy(req.key, key, key_len);
	if (ioctl(g_zxsec.fd, ZX_SEC_IOC_ALLOC_SESS, &req) < 0) {
		rc = -errno;
		memset(req.key, 0, sizeof(req.key));
		return rc;
	}
	*out_sess = req.sess_id;
	memset(req.key, 0, sizeof(req.key));
	return 0;
}

int zxsec_sess_free(uint32_t sess)
{
	int rc = zxsec_global_init();

	if (rc != 0)
		return rc;
	if (ioctl(g_zxsec.fd, ZX_SEC_IOC_FREE_SESS, &sess) < 0)
		rc = -errno;
	return rc;
}

/* Shared body for seal/open: `dir` picks the hardware direction, and the tag is
 * produced on encrypt and consumed on decrypt. */
static int zxsec_aead(uint8_t dir, uint32_t sess, const uint8_t *nonce,
		      const uint8_t *aad, size_t aad_len, uint8_t *buf,
		      size_t len, uint8_t *tag)
{
	struct zx_sec_op op;
	uint32_t base;
	uint32_t lane;
	uint32_t need;
	int rc;

	if (nonce == NULL || buf == NULL || tag == NULL)
		return -EINVAL;
	if (aad_len > ZXSEC_AAD_RESERVE || len > ZX_SEC_MAX_DATA_LEN - ZXSEC_TAG_LEN)
		return -EMSGSIZE;
	if (aad_len > 0 && aad == NULL)
		return -EINVAL;

	rc = zxsec_global_init();
	if (rc != 0)
		return rc;

	need = round_up(ZXSEC_AAD_RESERVE + (uint32_t)len + ZXSEC_TAG_LEN,
			ZXSEC_OP_ALIGN);
	lane = zxsec_lane_index();
	pthread_mutex_lock(&g_zxsec.lane[lane].lock);
	base = lane_reserve(lane, need);

	memset(&op, 0, sizeof(op));
	op.sess_id = sess;
	op.dir = dir;
	op.tag_len = ZXSEC_TAG_LEN;
	op.aad_len = (uint16_t)aad_len;
	op.data_off = base + ZXSEC_AAD_RESERVE;
	op.aad_off = base;
	op.payload_len = (uint32_t)len;
	memcpy(op.iv, nonce, 12);

	if (aad_len > 0)
		memcpy(g_zxsec.arena + op.aad_off, aad, aad_len);
	memcpy(g_zxsec.arena + op.data_off, buf, len);
	if (dir == ZX_SEC_DIR_DECRYPT)
		memcpy(g_zxsec.arena + op.data_off + len, tag, ZXSEC_TAG_LEN);

	rc = zxsec_submit(&op);
	if (rc == 0) {
		memcpy(buf, g_zxsec.arena + op.data_off, len);
		if (dir == ZX_SEC_DIR_ENCRYPT)
			memcpy(tag, g_zxsec.arena + op.data_off + len, ZXSEC_TAG_LEN);
	}

	if (g_zxsec.scrub)
		memset(g_zxsec.arena + op.aad_off, 0,
		       ZXSEC_AAD_RESERVE + len + ZXSEC_TAG_LEN);

	pthread_mutex_unlock(&g_zxsec.lane[lane].lock);
	return rc;
}

/* One record of a multi-op submission; layout is mirrored in src/lib.rs. */
struct zxsec_op_rec {
	uint32_t sess_id;
	uint8_t dir;
	uint8_t _pad[3];
	uint32_t len;
	uint16_t aad_len;
	uint16_t _pad2;
	uint64_t aad_ptr;
	uint64_t buf_ptr;
	uint64_t tag_ptr;
	uint8_t iv[16];
	int32_t rc;
	uint32_t _pad3;
};

/* Multi-op submission: every record is staged into one lane reservation and the
 * whole set goes down in a single SUBMIT_BATCH ioctl.
 *
 * This is the only way batching can pay here. zxsec_submit()'s Leader/Follower
 * micro-batcher needs two threads inside the device window at once, but an op
 * holds its lane lock from reserve to copy-back (the arena region must stay
 * stable while the device reads it), so a second caller on the same lane cannot
 * arrive. Coalescing has to be asked for explicitly by a caller that already
 * owns several records: a VMess frame's body plus its authenticated length, or
 * a burst of QUIC packets.
 *
 * Records may carry different sessions -- the descriptor holds one sess_id per
 * op. If the set does not fit a single lane the call degrades to one ioctl per
 * record instead of failing.
 */
int zxsec_aead_batch(struct zxsec_op_rec *recs, uint32_t count)
{
	struct zx_sec_op ops[ZXSEC_BATCH_MAX];
	uint32_t off[ZXSEC_BATCH_MAX];
	uint32_t need[ZXSEC_BATCH_MAX];
	uint32_t total = 0;
	uint32_t base;
	uint32_t lane;
	uint32_t i;
	int rc;

	if (recs == NULL || count == 0)
		return -EINVAL;
	if (count > ZXSEC_BATCH_MAX)
		return -E2BIG;
	for (i = 0; i < count; i++) {
		struct zxsec_op_rec *r = &recs[i];

		r->rc = 0;
		if (r->buf_ptr == 0 || r->tag_ptr == 0)
			return -EINVAL;
		if (r->aad_len > ZXSEC_AAD_RESERVE ||
		    r->len > ZX_SEC_MAX_DATA_LEN - ZXSEC_TAG_LEN)
			return -EMSGSIZE;
		if (r->aad_len > 0 && r->aad_ptr == 0)
			return -EINVAL;
		need[i] = round_up(ZXSEC_AAD_RESERVE + r->len + ZXSEC_TAG_LEN,
				   ZXSEC_OP_ALIGN);
		total += need[i];
	}

	rc = zxsec_global_init();
	if (rc != 0)
		return rc;

	/* One record, or more than a lane can hold: no batching to be had. */
	if (count == 1 || total > g_zxsec.lane_bytes) {
		for (i = 0; i < count; i++) {
			struct zxsec_op_rec *r = &recs[i];

			r->rc = zxsec_aead(r->dir, r->sess_id, r->iv,
					   (const uint8_t *)(uintptr_t)r->aad_ptr,
					   r->aad_len,
					   (uint8_t *)(uintptr_t)r->buf_ptr, r->len,
					   (uint8_t *)(uintptr_t)r->tag_ptr);
			if (r->rc != 0)
				return r->rc;
		}
		return 0;
	}

	lane = zxsec_lane_index();
	pthread_mutex_lock(&g_zxsec.lane[lane].lock);
	base = lane_reserve(lane, total);

	memset(ops, 0, sizeof(ops));
	for (i = 0; i < count; i++) {
		struct zxsec_op_rec *r = &recs[i];
		struct zx_sec_op *op = &ops[i];
		uint8_t *buf = (uint8_t *)(uintptr_t)r->buf_ptr;
		uint8_t *tag = (uint8_t *)(uintptr_t)r->tag_ptr;

		off[i] = (i == 0) ? base : off[i - 1] + need[i - 1];
		op->sess_id = r->sess_id;
		op->dir = r->dir;
		op->tag_len = ZXSEC_TAG_LEN;
		op->aad_len = r->aad_len;
		op->aad_off = off[i];
		op->data_off = off[i] + ZXSEC_AAD_RESERVE;
		op->payload_len = r->len;
		memcpy(op->iv, r->iv, 12);

		if (r->aad_len > 0)
			memcpy(g_zxsec.arena + op->aad_off,
			       (const uint8_t *)(uintptr_t)r->aad_ptr, r->aad_len);
		memcpy(g_zxsec.arena + op->data_off, buf, r->len);
		if (r->dir == ZX_SEC_DIR_DECRYPT)
			memcpy(g_zxsec.arena + op->data_off + r->len, tag,
			       ZXSEC_TAG_LEN);
	}

	__atomic_fetch_add(&g_zxsec.batch.ioctls, 1ULL, __ATOMIC_RELAXED);
	__atomic_fetch_add(&g_zxsec.batch.ops, (uint64_t)count, __ATOMIC_RELAXED);

	rc = zxsec_submit_batch_ioctl(ops, count);
	if (rc == 0) {
		for (i = 0; i < count; i++) {
			struct zxsec_op_rec *r = &recs[i];

			if (ops[i].status != 0) {
				r->rc = ops[i].status;
				continue;
			}
			memcpy((uint8_t *)(uintptr_t)r->buf_ptr,
			       g_zxsec.arena + ops[i].data_off, r->len);
			if (r->dir == ZX_SEC_DIR_ENCRYPT)
				memcpy((uint8_t *)(uintptr_t)r->tag_ptr,
				       g_zxsec.arena + ops[i].data_off + r->len,
				       ZXSEC_TAG_LEN);
		}
	}

	if (g_zxsec.scrub) {
		for (i = 0; i < count; i++)
			memset(g_zxsec.arena + off[i], 0, need[i]);
	}

	pthread_mutex_unlock(&g_zxsec.lane[lane].lock);

	if (rc != 0)
		return rc;
	for (i = 0; i < count; i++) {
		if (recs[i].rc != 0)
			return recs[i].rc;
	}
	return 0;
}

int zxsec_aead_seal(uint32_t sess, const uint8_t *nonce,
		    const uint8_t *aad, size_t aad_len,
		    uint8_t *buf, size_t len, uint8_t *tag)
{
	return zxsec_aead(ZX_SEC_DIR_ENCRYPT, sess, nonce, aad, aad_len, buf, len,
			  tag);
}

int zxsec_aead_open(uint32_t sess, const uint8_t *nonce,
		    const uint8_t *aad, size_t aad_len,
		    uint8_t *buf, size_t len, const uint8_t *tag)
{
	return zxsec_aead(ZX_SEC_DIR_DECRYPT, sess, nonce, aad, aad_len, buf, len,
			  (uint8_t *)(uintptr_t)tag);
}

/* Small-payload cutoff in bytes. Rust checks this before entering the device so
 * a 40-byte QUIC ACK never pays a ~12 us ioctl. CONCORD_ZXSEC_MIN_BYTES=0 puts
 * every packet back on SEC for A/B runs. */
uint32_t zxsec_min_bytes(void)
{
	int rc = zxsec_global_init();

	if (rc != 0)
		return 0;
	return g_zxsec.min_bytes;
}

/* Test-only microbenchmark behind `GET /zxsec/bench`.
 *
 * mode 0: one SUBMIT_ONE per op (what the data path does today)
 * mode 1: `batch` ops per SUBMIT_BATCH ioctl
 * mode 2: no device at all, just the two arena copies
 *
 * Bytes are put in the arena once, so 0 and 1 measure the syscall and the
 * device; 2 measures what a copy round trip would cost on its own. */
int zxsec_bench(uint32_t len, uint32_t batch, uint32_t iters, uint32_t mode,
		uint64_t *out_ns, uint64_t *out_ops, uint32_t *out_batch)
{
	struct zx_sec_op ops[ZXSEC_BATCH_MAX];
	uint8_t key[16];
	struct timespec t0, t1;
	uint32_t stride;
	uint32_t lane;
	uint32_t need;
	uint32_t base;
	uint32_t sess = 0;
	uint32_t i;
	uint32_t j;
	int rc;

	if (out_ns == NULL || out_ops == NULL || out_batch == NULL)
		return -EINVAL;
	*out_ns = 0;
	*out_ops = 0;
	*out_batch = 0;
	if (len < 32 || len > ZX_SEC_MAX_DATA_LEN || iters == 0)
		return -EINVAL;
	rc = zxsec_global_init();
	if (rc != 0)
		return rc;

	if (batch == 0)
		batch = 1;
	if (batch > ZXSEC_BATCH_MAX)
		batch = ZXSEC_BATCH_MAX;
	stride = round_up(ZXSEC_AAD_RESERVE + len + ZXSEC_TAG_LEN, ZXSEC_OP_ALIGN);
	if (stride * batch > g_zxsec.lane_bytes) {
		batch = g_zxsec.lane_bytes / stride;
		if (batch == 0)
			return -E2BIG;
	}
	need = stride * batch;

	for (i = 0; i < sizeof(key); i++)
		key[i] = (uint8_t)(i + 1);
	rc = zxsec_sess_alloc(ZX_SEC_ALG_AES_128_GCM, key, sizeof(key), &sess);
	if (rc != 0)
		return rc;

	lane = zxsec_lane_index();
	pthread_mutex_lock(&g_zxsec.lane[lane].lock);
	base = lane_reserve(lane, need);

	memset(ops, 0, sizeof(ops));
	for (i = 0; i < batch; i++) {
		uint32_t off = base + i * stride;

		memset(g_zxsec.arena + off, (int)(0xa0 + i), stride);
		ops[i].sess_id = sess;
		ops[i].dir = ZX_SEC_DIR_ENCRYPT;
		ops[i].tag_len = ZXSEC_TAG_LEN;
		ops[i].aad_off = off;
		ops[i].data_off = off + ZXSEC_AAD_RESERVE;
		ops[i].payload_len = len;
		for (j = 0; j < 12; j++)
			ops[i].iv[j] = (uint8_t)(0x40 + j);
	}

	clock_gettime(CLOCK_MONOTONIC, &t0);
	if (mode == 2) {
		uint8_t *src = malloc(len);

		if (src == NULL) {
			pthread_mutex_unlock(&g_zxsec.lane[lane].lock);
			(void)zxsec_sess_free(sess);
			return -ENOMEM;
		}
		for (j = 0; j < iters; j++) {
			for (i = 0; i < batch; i++) {
				uint32_t off = base + i * stride + ZXSEC_AAD_RESERVE;

				memcpy(g_zxsec.arena + off, src, len);
				memcpy(src, g_zxsec.arena + off, len);
			}
		}
		free(src);
		rc = 0;
	} else {
		for (j = 0; j < iters; j++) {
			if (mode == 0) {
				for (i = 0; i < batch; i++) {
					rc = zxsec_submit_batch_ioctl(&ops[i], 1);
					if (rc != 0)
						break;
				}
			} else {
				rc = zxsec_submit_batch_ioctl(ops, batch);
			}
			if (rc != 0)
				break;
		}
	}
	clock_gettime(CLOCK_MONOTONIC, &t1);
	pthread_mutex_unlock(&g_zxsec.lane[lane].lock);

	if (rc == 0) {
		*out_ns = (uint64_t)(t1.tv_sec - t0.tv_sec) * 1000000000ULL +
			  (uint64_t)(t1.tv_nsec - t0.tv_nsec);
		*out_ops = (uint64_t)iters * batch;
		*out_batch = batch;
	}
	(void)zxsec_sess_free(sess);
	return rc;
}

int zxsec_get_stats(struct zxsec_stats *out)
{
	int rc = zxsec_global_init();

	if (out == NULL)
		return -EINVAL;
	memset(out, 0, sizeof(*out));
	if (rc != 0)
		return rc;
	out->submit_one_ok =
		__atomic_load_n(&g_zxsec.submit_one_ok, __ATOMIC_RELAXED);
	out->submit_one_fallback =
		__atomic_load_n(&g_zxsec.submit_one_fallback, __ATOMIC_RELAXED);
	out->batch_ioctls = __atomic_load_n(&g_zxsec.batch.ioctls, __ATOMIC_RELAXED);
	out->batch_ops = __atomic_load_n(&g_zxsec.batch.ops, __ATOMIC_RELAXED);
	out->coalesced_batches =
		__atomic_load_n(&g_zxsec.batch.coal_batches, __ATOMIC_RELAXED);
	out->coalesced_ops =
		__atomic_load_n(&g_zxsec.batch.coal_ops, __ATOMIC_RELAXED);
	out->max_batch = __atomic_load_n(&g_zxsec.batch.max_batch, __ATOMIC_RELAXED);
	out->lanes = g_zxsec.lanes;
	out->min_bytes = g_zxsec.min_bytes;
	out->batching = g_zxsec.batch.enabled ? 1U : 0U;
	return 0;
}
