#ifndef MESHHARBOR_MOBILE_H
#define MESHHARBOR_MOBILE_H

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct MhMobileHandle MhMobileHandle;

/* Fail-closed OS socket protector callback (Android VpnService.protect / iOS bound iface). */
typedef bool (*mh_protect_fd_cb)(int32_t fd, void *user_data);

/* Event callback delivering UTF-8 JSON events to Swift/Kotlin. */
typedef void (*mh_event_cb)(const char *event_json, void *user_data);

/* Decoded H.264 Annex-B video frame callback for view-only PC viewer. */
typedef void (*mh_video_frame_cb)(
    const uint8_t *annexb_data,
    size_t len,
    uint64_t pts_us,
    bool is_keyframe,
    void *user_data
);

/* Decoded InputMsg JSON callback for Android AccessibilityService remote host. */
typedef void (*mh_remote_input_cb)(const char *input_json, void *user_data);

/* Terminal stdout/stderr byte callback for built-in MeshHarbor SSH client. */
typedef void (*mh_ssh_data_cb)(
    const char *session_id,
    const uint8_t *data,
    size_t len,
    void *user_data
);

/* Lifecycle */
MhMobileHandle *mh_mobile_create(
    const char *storage_dir,
    const char *os_name,          /* "android" or "ios" */
    const char *memory_profile,   /* "android" or "ios_extension" */
    mh_protect_fd_cb protect_cb,
    mh_event_cb event_cb,
    void *user_data
);
void mh_mobile_destroy(MhMobileHandle *handle);
void mh_mobile_free_string(char *ptr);

/* Generic JSON-RPC command bridge (returns newly allocated UTF-8 JSON; free with mh_mobile_free_string). */
char *mh_mobile_invoke_json(MhMobileHandle *handle, const char *method, const char *params_json);

/* VPN & TUN Lifecycle */
int32_t mh_mobile_vpn_start_fd(MhMobileHandle *handle, int32_t tun_fd, uint16_t mtu, const char *vpn_config_json);
int32_t mh_mobile_vpn_stop(MhMobileHandle *handle);
int32_t mh_mobile_vpn_rebind_network(MhMobileHandle *handle, bool low_power);

/* iOS NEPacketTunnelFlow packet bridge (alternative to raw tun_fd when using packetFlow read/write) */
int32_t mh_mobile_vpn_push_packet(MhMobileHandle *handle, const uint8_t *packet, size_t len);
typedef void (*mh_tun_write_cb)(const uint8_t *packet, size_t len, uint8_t ip_version, void *user_data);
void mh_mobile_vpn_set_write_callback(MhMobileHandle *handle, mh_tun_write_cb write_cb, void *user_data);

/* Built-in SSH session callbacks & I/O */
void mh_mobile_ssh_set_callback(MhMobileHandle *handle, mh_ssh_data_cb cb, void *user_data);
int32_t mh_mobile_ssh_write(MhMobileHandle *handle, const char *session_id, const uint8_t *data, size_t len);
int32_t mh_mobile_ssh_resize(MhMobileHandle *handle, const char *session_id, uint16_t cols, uint16_t rows);
int32_t mh_mobile_ssh_close(MhMobileHandle *handle, const char *session_id);

/* Remote Control / View-Only Viewer (only active when compiled with `rc-webrtc` feature) */
void mh_mobile_rc_set_viewer_callback(MhMobileHandle *handle, mh_video_frame_cb cb, void *user_data);
void mh_mobile_rc_set_host_input_callback(MhMobileHandle *handle, mh_remote_input_cb cb, void *user_data);
int32_t mh_mobile_rc_host_push_h264(
    MhMobileHandle *handle,
    const uint8_t *annexb_data,
    size_t len,
    uint64_t pts_us,
    bool is_keyframe
);
int32_t mh_mobile_rc_viewer_annotate(MhMobileHandle *handle, const char *annotate_json);
int32_t mh_mobile_rc_viewer_request_keyframe(MhMobileHandle *handle);

#ifdef __cplusplus
}
#endif

#endif /* MESHHARBOR_MOBILE_H */
