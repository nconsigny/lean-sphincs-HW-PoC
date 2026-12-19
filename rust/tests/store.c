// Native exercise of exactly the two device storage policies used by the Rust app.
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "lsf_dev.h"
#include "keccak.h"

static uint8_t flash[LSF_STORE_BYTES], snapshot[LSF_STORE_BYTES];
static uint8_t seed[32], prf[32];
static unsigned writes;
static lsf_dev_t dev;
static void check_range(uint32_t off, uint32_t len) {
    assert(len <= LSF_PAGE && off <= LSF_STORE_BYTES - len);
}
void lsf_store_read(uint32_t off, uint8_t *dst, uint32_t len) {
    check_range(off, len);
    memcpy(dst, flash + off, len);
}
static void check_secret(const uint8_t *p, size_t n) {
    for (size_t i = 0; i + 32 <= n; ++i) {
        assert(memcmp(p+i, seed, 32) != 0 && memcmp(p+i, prf, 32) != 0);
    }
}
void lsf_store_write(uint32_t off, const uint8_t *src, uint32_t len) {
    check_range(off, len);
    if (src) {
        check_secret(src, len);
        memcpy(flash + off, src, len);
    } else memset(flash + off, 0, len);
    ++writes;
}
static void clean(void) {
    static const uint8_t zeros[32] = {0};
    assert(!memcmp(dev.key.seed,zeros,32) && !memcmp(dev.key.prf,zeros,32));
    check_secret((const uint8_t *)&dev,sizeof(dev));
    check_secret(flash,sizeof(flash));
    for (unsigned i=0; i<2; ++i) {
        const uint8_t *hdr = flash + i * LSF_PAGE;
        assert(hdr[5]=='R' && !memcmp(hdr+20,zeros,32) && !memcmp(hdr+52+LSF_N,zeros,32));
    }
}
int main(void) {
    keccak_setup();
    for (unsigned i=0;i<32;++i) seed[i]=(uint8_t)(i+1);
    lsf_key_t key;
    lsf_keys(&key,seed);
    memcpy(prf,key.prf,32);
    lsf_dev_init(&dev);
    assert(lsf_dev_keygen_begin(&dev,seed)==LSF_MORE);
    assert(lsf_dev_keygen_step(&dev,32000)==LSF_MORE);
    lsf_dev_wipe(&dev);
    lsf_dev_init(&dev);
    assert(lsf_dev_keygen_resume(&dev,seed)==LSF_MORE);
    int rc;
    do {rc=lsf_dev_keygen_step(&dev,1700);} while(rc==LSF_MORE);
    assert(rc==LSF_OK);
    clean();
    uint8_t pk[LSF_PK_BYTES],m[LSF_MSG_BYTES]={1},bad[32]={0};
    assert(lsf_dev_public_key(&dev,pk));
    assert(lsf_dev_sign_begin(&dev,bad,m)==LSF_ERR_SEED);
    for (unsigned trial=0;trial<5;++trial) {
        memcpy(snapshot,flash,sizeof(flash));
        unsigned before=writes;
        assert(lsf_dev_sign_begin(&dev,seed,m)==LSF_MORE);
        do {
            rc=lsf_dev_sign_step(&dev,500);
            assert(lsf_dev_signature(&dev)==NULL);
        } while (rc==LSF_MORE);
        assert(rc==LSF_WAIT && writes==before && !memcmp(snapshot,flash,sizeof(flash)));
        assert(dev.count==(trial==4));
        if (trial==0) lsf_dev_abort(&dev);
        else if (trial<3) {
            uint8_t changed[LSF_MSG_BYTES]={2};
            assert(lsf_dev_sign_approve(&dev,trial==1?0:LSF_APPROVE_TOKEN,trial==1?m:changed)<0);
        } else {
            assert(lsf_dev_sign_approve(&dev,LSF_APPROVE_TOKEN,m)==LSF_OK);
            do {rc=lsf_dev_sign_step(&dev,1700);} while(rc==LSF_MORE);
            assert(rc==LSF_OK && lsf_dev_signature(&dev));
            assert(lsf_verify(pk,m,lsf_dev_signature(&dev)));
        }
        if(trial<3) assert(writes==before && !lsf_dev_signature(&dev));
        clean();
        lsf_dev_wipe(&dev);
        lsf_dev_init(&dev);
        assert(dev.count==(trial<3?0:trial-2));
    }
    flash[5] = 'D';
    flash[LSF_PAGE + 5] = 'D';
    unsigned last_write = writes;
    lsf_dev_init(&dev);
    assert(dev.load_error == LSF_LOAD_MODE && dev.key_status == LSF_KEY_NONE && writes == last_write);
    printf("PASS n=%u, resume, no stored seed or PRF, approval binding, no writes before approval, repeat signing and counter reload\n", LSF_N);
}
