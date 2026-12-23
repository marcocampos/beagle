#ifndef BEAGLE_H
#define BEAGLE_H

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct BeagleCancelToken BeagleCancelToken;

/* Invoked synchronously with a UTF-8 JSON ProgressEvent string. */
typedef void (*BeagleEventCallback)(const char *event_json, void *user_data);

const char *beagle_version(void);
void beagle_string_free(char *ptr);

BeagleCancelToken *beagle_cancel_token_new(void);
void beagle_cancel_token_cancel(BeagleCancelToken *token);
void beagle_cancel_token_free(BeagleCancelToken *token);

/* All *_json functions return heap-allocated JSON envelopes freed via beagle_string_free(). */
char *beagle_list_devices_json(bool include_all);
char *beagle_inspect_image_json(const char *image_path);
char *beagle_flash_json(
    const char *image_path,
    const char *target,
    const char *options_json, /* NULL for default FlashOptions */
    const BeagleCancelToken *cancel,
    BeagleEventCallback on_event,
    void *user_data
);

#ifdef __cplusplus
}
#endif

#endif /* BEAGLE_H */
