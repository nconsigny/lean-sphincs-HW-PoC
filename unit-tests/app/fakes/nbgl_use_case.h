#pragma once

// Stand-in for the SDK's lib_nbgl/include/nbgl_use_case.h (and the content types of nbgl_content.h) in the unit
// tests: the types, constants and use cases the application shell calls, with the SDK's names and field names.
// fake_sdk.c records each call (fake_sdk.h) and draws nothing.

#include <stdbool.h>  // bool
#include <stdint.h>   // uint*_t

typedef struct {
    uint16_t width;
    uint16_t height;
} nbgl_icon_details_t;

typedef void (*nbgl_callback_t)(void);
typedef void (*nbgl_choiceCallback_t)(bool confirm);
typedef void (*nbgl_contentActionCallback_t)(int token, uint8_t index, int page);

#define FIRST_USER_TOKEN 50
#define INIT_HOME_PAGE   0xff

typedef enum { OFF_STATE = 0, ON_STATE } nbgl_state_t;

typedef struct {
    const char *item;
    const char *value;
} nbgl_contentTagValue_t;

typedef struct nbgl_contentTagValueList_s {
    const nbgl_contentTagValue_t *pairs;
    uint8_t                       nbPairs;
    uint8_t                       nbMaxLinesForValue;
    bool                          wrapping;
} nbgl_contentTagValueList_t;

typedef struct {
    const char  *text;
    const char  *subText;
    nbgl_state_t initState;
    uint8_t      token;
} nbgl_contentSwitch_t;

typedef struct {
    const nbgl_contentSwitch_t *switches;
    uint8_t                     nbSwitches;
} nbgl_contentSwitchesList_t;

typedef enum { CENTERED_INFO = 0, SWITCHES_LIST = 6, INFOS_LIST = 7 } nbgl_contentType_t;

typedef struct {
    nbgl_contentType_t type;
    union {
        nbgl_contentSwitchesList_t switchesList;
    } content;
    nbgl_contentActionCallback_t contentActionCallback;
} nbgl_content_t;

typedef struct {
    bool                  callbackCallNeeded;
    const nbgl_content_t *contentsList;
    uint8_t               nbContents;
} nbgl_genericContents_t;

typedef struct {
    const char *const *infoTypes;
    const char *const *infoContents;
    uint8_t            nbInfos;
} nbgl_contentInfoList_t;

typedef struct {
    const char *text;
} nbgl_homeAction_t;

typedef struct {
    const char *text;
} nbgl_tipBox_t;

typedef enum { TYPE_TRANSACTION = 0, TYPE_MESSAGE, TYPE_OPERATION } nbgl_operationType_t;

typedef enum {
    STATUS_TYPE_TRANSACTION_SIGNED = 0,
    STATUS_TYPE_TRANSACTION_REJECTED,
    STATUS_TYPE_MESSAGE_SIGNED,
    STATUS_TYPE_MESSAGE_REJECTED,
    STATUS_TYPE_OPERATION_SIGNED,
    STATUS_TYPE_OPERATION_REJECTED,
    STATUS_TYPE_ADDRESS_VERIFIED,
    STATUS_TYPE_ADDRESS_REJECTED,
} nbgl_reviewStatusType_t;

void nbgl_useCaseHomeAndSettings(const char *appName, const nbgl_icon_details_t *appIcon, const char *tagline,
                                 const uint8_t initSettingPage, const nbgl_genericContents_t *settingContents,
                                 const nbgl_contentInfoList_t *infosList, const nbgl_homeAction_t *action,
                                 nbgl_callback_t quitCallback);
void nbgl_useCaseReview(nbgl_operationType_t operationType, const nbgl_contentTagValueList_t *tagValueList,
                        const nbgl_icon_details_t *icon, const char *reviewTitle, const char *reviewSubTitle,
                        const char *finishTitle, nbgl_choiceCallback_t choiceCallback);
void nbgl_useCaseReviewBlindSigning(nbgl_operationType_t operationType, const nbgl_contentTagValueList_t *tagValueList,
                                    const nbgl_icon_details_t *icon, const char *reviewTitle,
                                    const char *reviewSubTitle, const char *finishTitle, const nbgl_tipBox_t *dummy,
                                    nbgl_choiceCallback_t choiceCallback);
void nbgl_useCaseAddressReview(const char *address, const nbgl_contentTagValueList_t *additionalTagValueList,
                               const nbgl_icon_details_t *icon, const char *reviewTitle, const char *reviewSubTitle,
                               nbgl_choiceCallback_t choiceCallback);
void nbgl_useCaseChoice(const nbgl_icon_details_t *icon, const char *message, const char *subMessage,
                        const char *confirmText, const char *cancelText, nbgl_choiceCallback_t callback);
void nbgl_useCaseSpinner(const char *text);
void nbgl_useCaseStatus(const char *message, bool isSuccess, nbgl_callback_t quitCallback);
void nbgl_useCaseReviewStatus(nbgl_reviewStatusType_t reviewStatusType, nbgl_callback_t quitCallback);
