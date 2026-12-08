/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * shim_bench -- drives crates/zxsec/c/zx_sec_shim.c directly, with no network,
 * no rustls and no concord in the way.
 *
 * The end-to-end A/B can only push ~0.9 MB/s through a cheap hy2 node, which
 * leaves the SEC device 99% idle and hides any difference between the old
 * global-mutex shim and the lane-partitioned one. This harness saturates the
 * device instead: it is compiled twice, once against the shim at a given commit
 * and once against its successor, so the only variable is the shim itself.
 *
 * Usage: shim_bench [iters] [threads] [payload]
 *   iters    ops per thread per round (default 4000)
 *   threads  max thread count to probe, powers of two (default 4)
 *   payload  single payload size to run (default: 1250 and 16384)
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

/* Declared rather than included: the crate has no public C header, the Rust
 * side binds these five symbols directly. */
int zxsec_global_init(void);
int zxsec_sess_alloc(uint32_t alg, const uint8_t *key, uint32_t key_len,
		     uint32_t *out_sess);
int zxsec_sess_free(uint32_t sess);
int zxsec_aead_seal(uint32_t sess, const uint8_t *nonce,
		    const uint8_t *aad, size_t aad_len,
		    uint8_t *buf, size_t len, uint8_t *tag);
int zxsec_aead_open(uint32_t sess, const uint8_t *nonce,
		    const uint8_t *aad, size_t aad_len,
		    uint8_t *buf, size_t len, const uint8_t *tag);

#define ALG_AES_128_GCM 1U
#define TAG_LEN 16U
#define MAX_THREADS 16U

struct job {
	uint32_t sess;
	uint32_t iters;
	uint32_t payload;
	int dir; /* 0 seal, 1 open */
	int rc;
	uint64_t ns;
};

static uint64_t now_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void *worker(void *raw)
{
	struct job *j = raw;
	uint8_t *tmpl = malloc(j->payload);
	uint8_t *buf = malloc(j->payload);
	uint8_t *tag = calloc(1, TAG_LEN);
	uint8_t nonce[12] = { 0 };
	uint8_t aad[32];
	uint64_t t0;
	uint32_t i;
	int rc;

	if (tmpl == NULL || buf == NULL || tag == NULL) {
		j->rc = -1;
		return NULL;
	}
	memset(tmpl, 0x5a, j->payload);
	memset(aad, 0x11, sizeof(aad));

	/* open() writes plaintext back into the buffer, so every op starts from a
	 * fresh copy of the template. Both variants pay the same memcpy. */
	if (j->dir == 1) {
		rc = zxsec_aead_seal(j->sess, nonce, aad, sizeof(aad),
				     tmpl, j->payload, tag);
		if (rc != 0) {
			j->rc = rc;
			return NULL;
		}
	}
	memcpy(buf, tmpl, j->payload);
	j->rc = 0;

	t0 = now_ns();
	for (i = 0; i < j->iters; i++) {
		memcpy(buf, tmpl, j->payload);
		if (j->dir == 0)
			rc = zxsec_aead_seal(j->sess, nonce, aad, sizeof(aad),
					     buf, j->payload, tag);
		else
			rc = zxsec_aead_open(j->sess, nonce, aad, sizeof(aad),
					     buf, j->payload, tag);
		if (rc != 0) {
			j->rc = rc;
			break;
		}
	}
	j->ns = now_ns() - t0;
	free(tmpl);
	free(buf);
	free(tag);
	return NULL;
}

static int run(unsigned nthreads, unsigned payload, int dir, unsigned iters)
{
	pthread_t th[MAX_THREADS];
	struct job jobs[MAX_THREADS];
	uint64_t wall;
	double per_op, mbs;
	unsigned i;

	for (i = 0; i < nthreads; i++) {
		uint8_t key[16];
		int rc;

		memset(key, 0x22, sizeof(key));
		memset(&jobs[i], 0, sizeof(jobs[i]));
		rc = zxsec_sess_alloc(ALG_AES_128_GCM, key, sizeof(key),
				      &jobs[i].sess);
		if (rc != 0) {
			printf("  sess_alloc failed: %d\n", rc);
			return -1;
		}
		jobs[i].iters = iters;
		jobs[i].payload = payload;
		jobs[i].dir = dir;
	}

	wall = now_ns();
	for (i = 0; i < nthreads; i++)
		pthread_create(&th[i], NULL, worker, &jobs[i]);
	for (i = 0; i < nthreads; i++)
		pthread_join(th[i], NULL);
	wall = now_ns() - wall;

	for (i = 0; i < nthreads; i++) {
		if (jobs[i].rc != 0) {
			printf("  op failed on thread %u: %d\n", i, jobs[i].rc);
			for (i = 0; i < nthreads; i++)
				zxsec_sess_free(jobs[i].sess);
			return -1;
		}
		zxsec_sess_free(jobs[i].sess);
	}

	/* per_op is the wall clock each thread felt, i.e. latency per op while
	 * the other threads were also submitting. */
	per_op = (double)wall / ((double)nthreads * (double)iters);
	mbs = (double)nthreads * (double)iters * (double)payload / (wall / 1e9) / 1e6;

	printf("  %-4s threads=%2u payload=%5u  ns/op=%8.0f  MB/s=%7.1f\n",
	       dir == 0 ? "seal" : "open", nthreads, payload, per_op, mbs);
	return 0;
}

int main(int argc, char **argv)
{
	unsigned iters = 4000, maxthr = 4;
	unsigned payloads[2] = { 1250, 16384 };
	unsigned npay = 2, p;
	unsigned t;
	int rc;

	if (argc > 1)
		iters = (unsigned)strtoul(argv[1], NULL, 0);
	if (argc > 2)
		maxthr = (unsigned)strtoul(argv[2], NULL, 0);
	if (argc > 3) {
		payloads[0] = (unsigned)strtoul(argv[3], NULL, 0);
		npay = 1;
	}
	if (maxthr > MAX_THREADS)
		maxthr = MAX_THREADS;

	rc = zxsec_global_init();
	if (rc != 0) {
		printf("global_init failed: %d\n", rc);
		return 1;
	}
	printf("shim_bench iters=%u per thread, max threads=%u\n", iters, maxthr);

	for (p = 0; p < npay; p++) {
		printf(" payload=%u\n", payloads[p]);
		for (t = 1; t <= maxthr; t *= 2) {
			if (run(t, payloads[p], 0, iters) != 0)
				return 1;
			if (run(t, payloads[p], 1, iters) != 0)
				return 1;
		}
	}
	return 0;
}
