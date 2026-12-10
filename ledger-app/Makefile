ifeq ($(BOLOS_SDK),)
$(error Environment variable BOLOS_SDK is not set)
endif

include $(BOLOS_SDK)/Makefile.target

# leanSPHINCS: the Ledger Nano S Plus signer of leanSphincs as lean-sphincs commit 898685d defines it, standard
# users' profile (src/crypto/lsf.h, lsf_dev.h), with every fault countermeasure of lsf_dev.h. doc/DESIGN.md 3.4
# lists these settings; doc/APDU.md the commands. Comments stand on their own lines, and every test of a variable
# goes through $(strip ...): a comment after a value would leave spaces in it.
#
# The builds (scripts/build.sh):
#   default                            "leanSPHINCS final": the production shape
#   LSF_TEST_MODE=1                    "leanSPHINCS final TEST": host seeds, CLA 0xE1, statistics. NOT for a real key
#   LSF_TEST_MODE=1 LSF_FAULT_HOOK=1   "leanSPHINCS final FAULT": the TEST build with the fault injector, emulator only
#   LSF_TEST_MODE=1 LSF_LIFETIME=3     a TEST build with a lifetime of 3 signatures, emulator only

# 1: TEST build (CLA 0xE1, host seeds, statistics)
LSF_TEST_MODE ?= 0
# 1: the fault injector; needs LSF_TEST_MODE=1, else $(error)
LSF_FAULT_HOOK ?= 0
# slip21 or flash; any other value: $(error). Not used when LSF_TEST_MODE=1 (host seeds)
LSF_SEED_SOURCE ?= slip21
# 0: no slice before approval (doc/DESIGN.md 7.7)
LSF_PRECOMPUTE ?= 1
# empty: the scheme's 287,700. A number: only with LSF_TEST_MODE=1, else $(error) (tests/emu)
LSF_LIFETIME ?=

ifeq ($(filter $(strip $(LSF_TEST_MODE)),0 1),)
$(error LSF_TEST_MODE must be 0 or 1)
endif
ifeq ($(filter $(strip $(LSF_FAULT_HOOK)),0 1),)
$(error LSF_FAULT_HOOK must be 0 or 1)
endif
ifeq ($(filter $(strip $(LSF_PRECOMPUTE)),0 1),)
$(error LSF_PRECOMPUTE must be 0 or 1)
endif
ifeq ($(filter $(strip $(LSF_SEED_SOURCE)),slip21 flash),)
$(error LSF_SEED_SOURCE must be slip21 or flash)
endif
ifeq ($(strip $(LSF_FAULT_HOOK)),1)
ifneq ($(strip $(LSF_TEST_MODE)),1)
$(error LSF_FAULT_HOOK=1 needs LSF_TEST_MODE=1)
endif
endif
ifneq ($(strip $(LSF_LIFETIME)),)
ifneq ($(strip $(LSF_TEST_MODE)),1)
$(error LSF_LIFETIME is for TEST builds only (LSF_TEST_MODE=1))
endif
endif

# Derived, not set by hand: 1 when the header keeps the seed (TEST builds, whose seed is the host's, and
# LSF_SEED_SOURCE=flash), 0 for the SLIP-21 build. The engine's mode byte follows from it (doc/DESIGN.md 6.8).
ifeq ($(strip $(LSF_TEST_MODE)),1)
override LSF_SEED_STORED := 1
else ifeq ($(strip $(LSF_SEED_SOURCE)),flash)
override LSF_SEED_STORED := 1
else
override LSF_SEED_STORED := 0
endif

# Keccak-f is the second version of the PoC's permutation (keccak_v2_thumb2.S, the device-proven one).
KECCAK_PERM = 2

ifeq ($(strip $(LSF_FAULT_HOOK)),1)
APPNAME = "leanSPHINCS final FAULT"
else ifeq ($(strip $(LSF_TEST_MODE)),1)
APPNAME = "leanSPHINCS final TEST"
else
APPNAME = "leanSPHINCS final"
endif
APPVERSION_M = 0
APPVERSION_N = 8
APPVERSION_P = 0
APPVERSION = "$(APPVERSION_M).$(APPVERSION_N).$(APPVERSION_P)"

APP_SOURCE_PATH += src

ICON_NANOSP = icons/leansphincs_14px.gif
# Nano targets only; generated at build time, git-ignored
ICON_HOME_NANO = glyphs/home_leansphincs_14px.gif
# the SDK's glyph rule writes ICON_HOME_NANO but does not create its directory (a fresh clone has none)
$(shell mkdir -p glyphs)

# One curve, SLIP-21, and one SLIP-21 label: the mask then holds the SLIP-21 bit only. The real label only in the
# build that derives the real key; the TEST, FAULT and flash-seed builds declare their own. src/platform/seed.h
# (SEED_LABEL) follows the same rule from LSF_SEED_STORED: the label the app asks the OS for (doc/DESIGN.md 8.3).
# Set with "override", as LSF_SEED_STORED is: a make command line cannot give a TEST build the real label, or any
# build another curve (scripts/build.sh reads the label back from each ELF it makes).
override CURVE_APP_LOAD_PARAMS := slip21
ifeq ($(strip $(LSF_SEED_STORED)),0)
override PATH_SLIP21_APP_LOAD_PARAMS := "LEANSPHINCS"
else
override PATH_SLIP21_APP_LOAD_PARAMS := "LEANSPHINCS-TEST"
endif

VARIANT_PARAM = COIN
VARIANT_VALUES = leansphincs

ENABLE_NBGL_FOR_NANO_DEVICES = 1
ENABLE_STACK_PROTECTOR = 1
# The app has no use for U2F; with U2F declared the SDK hands a U2F cancel packet to an app that owes an answer
# (doc/DESIGN.md 7.5).
DISABLE_STANDARD_U2F = 1

DEFINES += LSF_TEST_MODE=$(strip $(LSF_TEST_MODE)) LSF_FAULT_HOOK=$(strip $(LSF_FAULT_HOOK))
DEFINES += LSF_SEED_STORED=$(LSF_SEED_STORED) LSF_PRECOMPUTE=$(strip $(LSF_PRECOMPUTE)) KECCAK_PERM=$(KECCAK_PERM)
ifneq ($(strip $(LSF_LIFETIME)),)
DEFINES += LSF_LIFETIME=$(strip $(LSF_LIFETIME))
endif
# A .su file per object (frame sizes), read by scripts/stack-estimate.py. No effect on the code.
CFLAGS += -fstack-usage

include $(BOLOS_SDK)/Makefile.standard_app

# The SDK builds apps at -Oz; the crypto (src/crypto) at -O3.
CRYPTO_OBJ_DIR = $(OBJ_DIR)/app/$(patsubst $(APP_DIR)/%,%,$(CURDIR))/src/crypto
$(CRYPTO_OBJ_DIR)/%.o: CFLAGS += -O3
