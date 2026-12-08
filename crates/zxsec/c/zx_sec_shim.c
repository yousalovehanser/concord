/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Minimal process-global bridge from Concord's TLS record AEAD to the
 * ZX279133/ZX279132 BTTL SEC userspace zero-copy device.
 *
 * The device API already owns a write-combining arena and performs one
 * synchronous ioctl per operation. A single mutex and rotating arena slot keep
 * the integration small and avoid kernel/user bounce buffers. Node traffic is
 * far below the SEC throughput limit, so serialization is not the bottleneck.
 */
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

#include "zx279133_sec.h"

#define ZXSEC_ARENA_REQUEST (2U * 1024U * 1024U)
#define ZXSEC_TAG_LEN 16U
#define ZXSEC_AAD_OFFSET 0U
#define ZXSEC_DATA_OFFSET 64U

struct zxsec_state {
	int fd;
	uint8_t *arena;
	struct zx_sec_info info;
	uint32_t next_slot;
	bool ready;
	int rc;
	pthread_mutex_t lock;
};

static struct zxsec_state g_zxsec;
static pthread_once_t g_once = PTHREAD_ONCE_INIT;

static void zxsec_init_once(void)
{
	struct zx_sec_arena_req areq;
	const char *disable;
	void *map;

	memset(&g_zxsec, 0, sizeof(g_zxsec));
	g_zxsec.fd = -1;
	g_zxsec.rc = -ENODEV;
	pthread_mutex_init(&g_zxsec.lock, NULL);

	disable = getenv("CONCORD_ZXSEC");
	if (disable != NULL && strcmp(disable, "0") == 0) {
		g_zxsec.rc = -EOPNOTSUPP;
		return;
	}

	g_zxsec.fd = open(ZX_SEC_DEV_PATH, O_RDWR | O_CLOEXEC);
	if (g_zxsec.fd < 0) {
		g_zxsec.rc = -errno;
		return;
	}

	memset(&areq, 0, sizeof(areq));
	areq.size = ZXSEC_ARENA_REQUEST;
	if (ioctl(g_zxsec.fd, ZX_SEC_IOC_INIT_ARENA, &areq) < 0) {
		g_zxsec.rc = -errno;
		goto fail;
	}
	if (ioctl(g_zxsec.fd, ZX_SEC_IOC_GET_INFO, &g_zxsec.info) < 0) {
		g_zxsec.rc = -errno;
		goto fail;
	}
	if (g_zxsec.info.abi_version != ZX_SEC_ABI_VERSION ||
	    g_zxsec.info.slot_size < ZXSEC_DATA_OFFSET + 128U ||
	    g_zxsec.info.arena_size < g_zxsec.info.slot_size ||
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

static int zxsec_locked(void)
{
	int rc = zxsec_global_init();

	if (rc != 0)
		return rc;
	pthread_mutex_lock(&g_zxsec.lock);
	if (!g_zxsec.ready) {
		pthread_mutex_unlock(&g_zxsec.lock);
		return -ENODEV;
	}
	return 0;
}

static int zxsec_submit(struct zx_sec_op *op)
{
	struct zx_sec_batch batch;

	memset(&batch, 0, sizeof(batch));
	batch.ops_ptr = (uint64_t)(uintptr_t)op;
	batch.count = 1;
	if (ioctl(g_zxsec.fd, ZX_SEC_IOC_SUBMIT_BATCH, &batch) < 0)
		return -errno;
	if (batch.done != 1)
		return -EIO;
	return op->status;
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

	rc = zxsec_locked();
	if (rc != 0)
		return rc;

	memset(&req, 0, sizeof(req));
	req.alg = alg;
	req.key_len = key_len;
	memcpy(req.key, key, key_len);
	if (ioctl(g_zxsec.fd, ZX_SEC_IOC_ALLOC_SESS, &req) < 0) {
		rc = -errno;
		pthread_mutex_unlock(&g_zxsec.lock);
		return rc;
	}
	*out_sess = req.sess_id;
	pthread_mutex_unlock(&g_zxsec.lock);
	memset(req.key, 0, sizeof(req.key));
	return 0;
}

int zxsec_sess_free(uint32_t sess)
{
	int rc = zxsec_locked();

	if (rc != 0)
		return rc;
	if (ioctl(g_zxsec.fd, ZX_SEC_IOC_FREE_SESS, &sess) < 0)
		rc = -errno;
	pthread_mutex_unlock(&g_zxsec.lock);
	return rc;
}

static int zxsec_prepare(uint32_t sess, uint8_t dir, const uint8_t *nonce,
			 const uint8_t *aad, size_t aad_len, size_t payload_len,
			 uint32_t *base, struct zx_sec_op *op)
{
	uint32_t slots;
	uint32_t off;

	if (nonce == NULL || op == NULL || base == NULL)
		return -EINVAL;
	if (aad_len > 128U || payload_len > ZX_SEC_MAX_DATA_LEN - ZXSEC_TAG_LEN)
		return -EMSGSIZE;
	if (aad_len > 0 && aad == NULL)
		return -EINVAL;

	slots = g_zxsec.info.arena_size / g_zxsec.info.slot_size;
	if (slots == 0)
		return -ENODEV;
	off = g_zxsec.next_slot++ % slots;
	*base = off * g_zxsec.info.slot_size;
	if ((size_t)*base + ZXSEC_DATA_OFFSET + payload_len + ZXSEC_TAG_LEN >
	    g_zxsec.info.arena_size)
		return -EINVAL;

	memset(op, 0, sizeof(*op));
	op->sess_id = sess;
	op->dir = (uint8_t)dir;
	op->tag_len = ZXSEC_TAG_LEN;
	op->aad_len = (uint16_t)aad_len;
	op->data_off = *base + ZXSEC_DATA_OFFSET;
	op->aad_off = *base + ZXSEC_AAD_OFFSET;
	op->payload_len = (uint32_t)payload_len;
	memcpy(op->iv, nonce, 12);
	if (aad_len > 0)
		memcpy(g_zxsec.arena + *base + ZXSEC_AAD_OFFSET, aad, aad_len);
	return 0;
}

int zxsec_aead_seal(uint32_t sess, const uint8_t *nonce,
		    const uint8_t *aad, size_t aad_len,
		    uint8_t *buf, size_t len, uint8_t *tag)
{
	struct zx_sec_op op;
	uint32_t base = 0;
	bool prepared = false;
	int rc;

	if (buf == NULL || tag == NULL)
		return -EINVAL;
	rc = zxsec_locked();
	if (rc != 0)
		return rc;

	rc = zxsec_prepare(sess, ZX_SEC_DIR_ENCRYPT, nonce, aad, aad_len, len,
			   &base, &op);
	if (rc != 0)
		goto out;
	prepared = true;
	memcpy(g_zxsec.arena + base + ZXSEC_DATA_OFFSET, buf, len);

	rc = zxsec_submit(&op);
	if (rc != 0)
		goto out;
	memcpy(buf, g_zxsec.arena + base + ZXSEC_DATA_OFFSET, len);
	memcpy(tag, g_zxsec.arena + base + ZXSEC_DATA_OFFSET + len, ZXSEC_TAG_LEN);

out:
	if (prepared)
		memset(g_zxsec.arena + base, 0, ZXSEC_DATA_OFFSET + len + ZXSEC_TAG_LEN);
	pthread_mutex_unlock(&g_zxsec.lock);
	return rc;
}

int zxsec_aead_open(uint32_t sess, const uint8_t *nonce,
		    const uint8_t *aad, size_t aad_len,
		    uint8_t *buf, size_t len, const uint8_t *tag)
{
	struct zx_sec_op op;
	uint32_t base = 0;
	bool prepared = false;
	int rc;

	if (buf == NULL || tag == NULL)
		return -EINVAL;
	rc = zxsec_locked();
	if (rc != 0)
		return rc;

	rc = zxsec_prepare(sess, ZX_SEC_DIR_DECRYPT, nonce, aad, aad_len, len,
			   &base, &op);
	if (rc != 0)
		goto out;
	prepared = true;
	memcpy(g_zxsec.arena + base + ZXSEC_DATA_OFFSET, buf, len);
	memcpy(g_zxsec.arena + base + ZXSEC_DATA_OFFSET + len, tag, ZXSEC_TAG_LEN);

	rc = zxsec_submit(&op);
	if (rc != 0)
		goto out;
	memcpy(buf, g_zxsec.arena + base + ZXSEC_DATA_OFFSET, len);

out:
	if (prepared)
		memset(g_zxsec.arena + base, 0, ZXSEC_DATA_OFFSET + len + ZXSEC_TAG_LEN);
	pthread_mutex_unlock(&g_zxsec.lock);
	return rc;
}
