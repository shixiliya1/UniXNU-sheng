/* SPDX-License-Identifier: GPL-2.0-only */
/* sheng has one IrisMedia sink per codec device. Publish one bridge at a time.
 * VideoProbe calls this after start() has registered both the platform and its
 * worker threads. A boot option selects the original transport for comparison. */
#include <pexpert/pexpert.h>
#include "QcomIrisDevice.h"
#if defined(SHENG_IRIS_APPLE_VIDEO)
#include "AppleVideo.h"
#endif

extern "C" int vt_paravirt_attach(void);
extern "C" volatile int native_vtpv_stats[4];
volatile int native_vtpv_stats[4];

extern "C" void qcom_iris_video_publish(void)
{
    if (!QcomIrisDeviceReady()) return;
#if defined(SHENG_IRIS_APPLE_VIDEO)
    unsigned native = 1;
    PE_parse_boot_argn("iris-apple-video", &native, sizeof native);
    if (native) {
        // Do not install the legacy callbacks even on partial publication.
        // The native driver reports its own stage in kern.iris_apple_video_stats.
        if (qcom_iris_apple_video_attach() != 0) native_vtpv_stats[0] = -1;
        return;
    }
#endif
    native_vtpv_stats[0] = vt_paravirt_attach() ? -1 : 1;
}
