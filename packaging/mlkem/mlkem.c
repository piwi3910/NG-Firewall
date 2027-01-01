/*
 * Post-quantum key exchange (ML-KEM, FIPS 203) for the strongSwan of Debian 13.
 *
 * strongSwan has it since 6.0.2, and Debian 13 has 6.0.1. This plugin only passes
 * the work to the OpenSSL of Debian, so fixes of the cryptography come from there.
 * It is no longer needed once Debian's strongSwan has ML-KEM itself.
 *
 * Follows src/libstrongswan/plugins/openssl/openssl_kem.c of strongSwan 6.0.2:
 * Copyright (C) 2025 Tobias Brunner
 * Copyright (C) 2024 Gerardo Ravago
 * Copyright (C) secunet Security Networks AG
 *
 * Unlike the rest of Kuvryn Guard, this file is under the GNU General Public
 * License, version 2 or (at your option) any later version, because it becomes
 * part of strongSwan. See <https://www.gnu.org/licenses/>. It comes WITHOUT ANY
 * WARRANTY, without even the implied warranty of MERCHANTABILITY or FITNESS FOR A
 * PARTICULAR PURPOSE.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include <library.h>
#include <plugins/plugin.h>
#include <crypto/key_exchange.h>

#include <openssl/evp.h>

typedef struct private_mlkem_t private_mlkem_t;

struct private_mlkem_t {
	key_exchange_t public;
	key_exchange_method_t method;
	/* The key pair. Only the side that starts has one. */
	EVP_PKEY *key;
	/* What the other side sends back instead of a public key. */
	chunk_t ciphertext;
	chunk_t secret;
};

static const char *algorithm(key_exchange_method_t method)
{
	switch (method)
	{
		case ML_KEM_512:
			return "ML-KEM-512";
		case ML_KEM_768:
			return "ML-KEM-768";
		case ML_KEM_1024:
			return "ML-KEM-1024";
		default:
			return NULL;
	}
}

METHOD(key_exchange_t, get_method, key_exchange_method_t, private_mlkem_t *this)
{
	return this->method;
}

static bool generate(private_mlkem_t *this)
{
	EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, algorithm(this->method), NULL);
	bool ok = ctx && EVP_PKEY_keygen_init(ctx) > 0 && EVP_PKEY_keygen(ctx, &this->key) > 0;

	EVP_PKEY_CTX_free(ctx);
	return ok;
}

METHOD(key_exchange_t, get_public_key, bool, private_mlkem_t *this, chunk_t *value)
{
	size_t len = 0;

	if (this->ciphertext.ptr)
	{
		*value = chunk_clone(this->ciphertext);
		return TRUE;
	}
	if ((!this->key && !generate(this)) ||
		EVP_PKEY_get_raw_public_key(this->key, NULL, &len) <= 0)
	{
		return FALSE;
	}
	*value = chunk_alloc(len);
	if (EVP_PKEY_get_raw_public_key(this->key, value->ptr, &value->len) <= 0)
	{
		chunk_free(value);
		return FALSE;
	}
	return TRUE;
}

METHOD(key_exchange_t, get_shared_secret, bool, private_mlkem_t *this, chunk_t *secret)
{
	if (!this->secret.ptr)
	{
		return FALSE;
	}
	*secret = chunk_clone(this->secret);
	return TRUE;
}

static bool decapsulate(private_mlkem_t *this, chunk_t ciphertext)
{
	EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, this->key, NULL);
	size_t len = 0;
	bool ok = FALSE;

	if (ctx && EVP_PKEY_decapsulate_init(ctx, NULL) > 0 &&
		EVP_PKEY_decapsulate(ctx, NULL, &len, ciphertext.ptr, ciphertext.len) > 0)
	{
		this->secret = chunk_alloc(len);
		ok = EVP_PKEY_decapsulate(ctx, this->secret.ptr, &this->secret.len,
								  ciphertext.ptr, ciphertext.len) > 0;
		if (!ok)
		{
			chunk_clear(&this->secret);
		}
	}
	EVP_PKEY_CTX_free(ctx);
	return ok;
}

static bool encapsulate(private_mlkem_t *this, chunk_t key)
{
	/* This refuses keys of a wrong length or with values out of range. */
	EVP_PKEY *pub = EVP_PKEY_new_raw_public_key_ex(NULL, algorithm(this->method), NULL, key.ptr, key.len);
	EVP_PKEY_CTX *ctx = pub ? EVP_PKEY_CTX_new_from_pkey(NULL, pub, NULL) : NULL;
	size_t clen = 0, slen = 0;
	bool ok = FALSE;

	if (ctx && EVP_PKEY_encapsulate_init(ctx, NULL) > 0 &&
		EVP_PKEY_encapsulate(ctx, NULL, &clen, NULL, &slen) > 0)
	{
		this->ciphertext = chunk_alloc(clen);
		this->secret = chunk_alloc(slen);
		ok = EVP_PKEY_encapsulate(ctx, this->ciphertext.ptr, &this->ciphertext.len,
								  this->secret.ptr, &this->secret.len) > 0;
		if (!ok)
		{
			chunk_free(&this->ciphertext);
			chunk_clear(&this->secret);
		}
	}
	EVP_PKEY_CTX_free(ctx);
	EVP_PKEY_free(pub);
	return ok;
}

METHOD(key_exchange_t, set_public_key, bool, private_mlkem_t *this, chunk_t value)
{
	if (this->secret.ptr || this->ciphertext.ptr)
	{
		return FALSE; /* only once */
	}
	return this->key ? decapsulate(this, value) : encapsulate(this, value);
}

METHOD(key_exchange_t, destroy, void, private_mlkem_t *this)
{
	EVP_PKEY_free(this->key);
	chunk_free(&this->ciphertext);
	chunk_clear(&this->secret);
	free(this);
}

static key_exchange_t *mlkem_create(key_exchange_method_t method)
{
	private_mlkem_t *this;

	if (!algorithm(method))
	{
		return NULL;
	}
	INIT(this,
		.public = {
			.get_shared_secret = _get_shared_secret,
			.set_public_key = _set_public_key,
			.get_public_key = _get_public_key,
			.get_method = _get_method,
			.destroy = _destroy,
		},
		.method = method,
	);
	return &this->public;
}

METHOD(plugin_t, get_name, char*, plugin_t *this)
{
	return "kvguard-mlkem";
}

METHOD(plugin_t, get_features, int, plugin_t *this, plugin_feature_t *features[])
{
	static plugin_feature_t f[] = {
		PLUGIN_REGISTER(KE, mlkem_create),
			PLUGIN_PROVIDE(KE, ML_KEM_512),
			PLUGIN_PROVIDE(KE, ML_KEM_768),
			PLUGIN_PROVIDE(KE, ML_KEM_1024),
	};
	*features = f;
	return countof(f);
}

METHOD(plugin_t, plugin_destroy, void, plugin_t *this)
{
	free(this);
}

/* strongSwan finds the plugin by this name. */
plugin_t *kvguard_mlkem_plugin_create()
{
	plugin_t *this;

	INIT(this,
		.get_name = _get_name,
		.get_features = _get_features,
		.destroy = _plugin_destroy,
	);
	return this;
}
