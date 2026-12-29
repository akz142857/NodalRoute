#pragma once
#include <stdint.h>
#include <stddef.h>

// UTF-8 source to JSON. No pointers escape this call. Only positive lengths
// indicate success. Never log either buffer, including on error.
int32_t nr_ios_compile(const uint8_t *input, size_t size, size_t selected,
                       uint8_t *output, size_t capacity);

// Only for user-reviewed HTTPS subscription previews. Same buffer rules.
// -5: unsupported protocols, -6: incompatible node settings or data,
// -7: no standalone nodes. Do not expose raw response data on failure.
int32_t nr_ios_extract(const uint8_t *input, size_t size, uint8_t *output, size_t capacity);

// User-authored policy and optional local Rule Lab query.
int32_t nr_ios_policy(const uint8_t *input, size_t size, uint8_t *output, size_t capacity);

// Local editor only. Output contains credentials. Clear after use.
int32_t nr_ios_catalog(const uint8_t *input, size_t size, uint8_t *output, size_t capacity);
