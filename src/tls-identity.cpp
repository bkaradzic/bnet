/*
 * Copyright 2010-2026 Branimir Karadzic. All rights reserved.
 * License: https://github.com/bkaradzic/bnet/blob/master/LICENSE
 */

#include "bnet_p.h"

#include <mbedtls/ctr_drbg.h>
#include <mbedtls/ecp.h>
#include <mbedtls/entropy.h>
#include <mbedtls/pk.h>
#include <mbedtls/sha256.h>
#include <mbedtls/x509_crt.h>

extern "C" void* bnetTlsCalloc(size_t _num, size_t _size)
{
	if (0 != _size
	&&  _num > SIZE_MAX / _size)
	{
		return NULL;
	}

	bx::AllocatorBlkI* allocator = NULL != bnet::g_allocatorBlk
		? bnet::g_allocatorBlk
		: bx::getDefaultAllocatorBlk()
		;

	const size_t size = _num * _size;
	void* ptr = bx::allocPtr(allocator, size);

	if (NULL != ptr)
	{
		bx::memSet(ptr, 0, size);
	}

	return ptr;
}

extern "C" void bnetTlsFree(void* _ptr)
{
	bx::freePtr(_ptr);
}

namespace bnet
{
	static constexpr uint32_t kIdentitySerialSize  = 16;
	static constexpr const char* kIdentityNotBefore = "20000101000000";
	static constexpr const char* kIdentityNotAfter  = "20991231235959";

	void tlsHashDer(const void* _der, uint32_t _size, uint8_t* _outHash)
	{
		const int result = mbedtls_sha256( (const unsigned char*)_der, _size, _outHash, 0);
		BX_UNUSED(result);
	}

	bool createIdentity(char* _outCert, uint32_t _certSize, char* _outKey, uint32_t _keySize, const char* _subject)
	{
		if (NULL == _outCert
		||  NULL == _outKey
		||  NULL == _subject)
		{
			return false;
		}

		mbedtls_entropy_context  entropy;
		mbedtls_ctr_drbg_context drbg;
		mbedtls_pk_context       key;
		mbedtls_x509write_cert   crt;

		mbedtls_entropy_init(&entropy);
		mbedtls_ctr_drbg_init(&drbg);
		mbedtls_pk_init(&key);
		mbedtls_x509write_crt_init(&crt);

		int err = mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &entropy, NULL, 0);

		if (0 == err)
		{
			err = mbedtls_pk_setup(&key, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY) );
		}

		if (0 == err)
		{
			err = mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, mbedtls_pk_ec(key), mbedtls_ctr_drbg_random, &drbg);
		}

		uint8_t serial[kIdentitySerialSize];

		if (0 == err)
		{
			err = mbedtls_ctr_drbg_random(&drbg, serial, sizeof(serial) );
			serial[0] &= 0x7f;
			serial[0] |= 0x40;
		}

		if (0 == err)
		{
			mbedtls_x509write_crt_set_version(&crt, MBEDTLS_X509_CRT_VERSION_3);
			mbedtls_x509write_crt_set_md_alg(&crt, MBEDTLS_MD_SHA256);
			mbedtls_x509write_crt_set_subject_key(&crt, &key);
			mbedtls_x509write_crt_set_issuer_key(&crt, &key);
			err = mbedtls_x509write_crt_set_subject_name(&crt, _subject);
		}

		if (0 == err)
		{
			err = mbedtls_x509write_crt_set_issuer_name(&crt, _subject);
		}

		if (0 == err)
		{
			err = mbedtls_x509write_crt_set_serial_raw(&crt, serial, sizeof(serial) );
		}

		if (0 == err)
		{
			err = mbedtls_x509write_crt_set_validity(&crt, kIdentityNotBefore, kIdentityNotAfter);
		}

		if (0 == err)
		{
			err = mbedtls_x509write_crt_set_basic_constraints(&crt, 0, -1);
		}

		if (0 == err)
		{
			err = mbedtls_x509write_crt_pem(&crt, (unsigned char*)_outCert, _certSize, mbedtls_ctr_drbg_random, &drbg);
		}

		if (0 == err)
		{
			err = mbedtls_pk_write_key_pem(&key, (unsigned char*)_outKey, _keySize);
		}

		if (0 != err)
		{
			BX_TRACE("Identity create failed -0x%04x.", -err);
		}

		mbedtls_x509write_crt_free(&crt);
		mbedtls_pk_free(&key);
		mbedtls_ctr_drbg_free(&drbg);
		mbedtls_entropy_free(&entropy);

		return 0 == err;
	}

	bool getCertHash(const char* _cert, uint8_t* _outHash)
	{
		if (NULL == _cert)
		{
			return false;
		}

		mbedtls_x509_crt crt;
		mbedtls_x509_crt_init(&crt);

		const bool ok = 0 == mbedtls_x509_crt_parse(&crt, (const unsigned char*)_cert, bx::strLen(_cert) + 1);

		if (ok)
		{
			tlsHashDer(crt.raw.p, uint32_t(crt.raw.len), _outHash);
		}

		mbedtls_x509_crt_free(&crt);
		return ok;
	}

} // namespace bnet
