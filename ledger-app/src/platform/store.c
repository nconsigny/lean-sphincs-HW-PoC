// The app's NVM object, the engine's two store functions and the settings record (doc/DESIGN.md 10).

#include <stddef.h>  // offsetof
#include <stdint.h>  // uint*_t
#include <string.h>  // memcpy, memset

#include "os.h"  // nvm_write, PIC

#include "store.h"

const app_nvm_t N_nvm_real;

LSF_STATIC_ASSERT(sizeof(app_nvm_t) == 89088u && APP_NVM_BYTES == 89088u && LSF_STORE_BYTES % LSF_PAGE == 0u,
                  the_nvm_object_is_174_pages);
LSF_STATIC_ASSERT(offsetof(app_nvm_t, store) == 0u && offsetof(app_nvm_t, settings) == APP_NVM_SETTINGS_OFF
                      && offsetof(app_nvm_t, guard) == APP_NVM_GUARD_OFF,
                  the_store_is_at_offset_0_then_the_settings_then_the_guard);
LSF_STATIC_ASSERT(SETTINGS_RECORD_BYTES <= LSF_PAGE, the_settings_record_fits_its_page);

#define N_nvm ((const uint8_t *) PIC(&N_nvm_real))

// The one check of every access: [off, off + len) lies inside the region [base, base + size) of the object, which
// itself lies before the guard page, and len is at most one page. No addition can wrap.
static bool nvm_range_ok(uint32_t base, uint32_t size, uint32_t off, uint32_t len) {
    return base <= APP_NVM_GUARD_OFF && size <= APP_NVM_GUARD_OFF - base && len <= LSF_PAGE && off <= size
           && len <= size - off;
}

static void nvm_get(uint32_t base, uint32_t size, uint32_t off, uint8_t *dst, uint32_t len) {
    if (!nvm_range_ok(base, size, off, len)) {
        memset(dst, 0, len);
        return;
    }
    memcpy(dst, N_nvm + base + off, len);
}

static void nvm_put(uint32_t base, uint32_t size, uint32_t off, const uint8_t *src, uint32_t len) {
    if (!nvm_range_ok(base, size, off, len)) {
        return;
    }
    nvm_write((void *) (N_nvm + base + off), (void *) src, len);  // src == NULL writes zeros
}

// ---- What the engine needs from the platform (lsf_dev.h) ----

// Both stay inside the engine's store whatever the engine asks: one page at most, inside the store; a bad request
// does nothing (a read longer than a page leaves dst alone, any other bad read gives zeros), as 0.7.0.
void lsf_store_read(uint32_t off, uint8_t *dst, uint32_t len) {
    if (len > LSF_PAGE) {
        return;
    }
    nvm_get(0u, LSF_STORE_BYTES, off, dst, len);
}

void lsf_store_write(uint32_t off, const uint8_t *src, uint32_t len) {
    nvm_put(0u, LSF_STORE_BYTES, off, src, len);
}

// ---- The settings record ----

static const uint8_t SETTINGS_MAGIC[4] = {'L', 'S', 'F', 'P'};

bool settings_blind_signing(void) {
    uint8_t r[SETTINGS_RECORD_BYTES];
    nvm_get(APP_NVM_SETTINGS_OFF, LSF_PAGE, 0u, r, sizeof(r));
    return memcmp(r, SETTINGS_MAGIC, sizeof(SETTINGS_MAGIC)) == 0 && r[4] == SETTINGS_VERSION
           && r[5] == SETTINGS_BLIND_ON && r[6] == 0u && r[7] == 0u;
}

void settings_set_blind_signing(bool enabled) {
    uint8_t r[SETTINGS_RECORD_BYTES] = {0};
    memcpy(r, SETTINGS_MAGIC, sizeof(SETTINGS_MAGIC));
    r[4] = SETTINGS_VERSION;
    r[5] = enabled ? SETTINGS_BLIND_ON : 0u;
    nvm_put(APP_NVM_SETTINGS_OFF, LSF_PAGE, 0u, r, sizeof(r));
}
