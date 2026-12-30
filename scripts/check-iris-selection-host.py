#!/usr/bin/env python3
"""Verify transport selection using the production board code and mock sinks."""
from pathlib import Path
import os
import subprocess
import tempfile

device = Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory(prefix='sheng-iris-') as temp:
    w = Path(temp)
    (w / 'pexpert').mkdir()
    (w / 'pexpert' / 'pexpert.h').write_text(
        '#include <stddef.h>\nextern int PE_parse_boot_argn(const char *, void *, size_t);\n')
    (w / 'QcomIrisDevice.h').write_text('bool QcomIrisDeviceReady(void);\n')
    (w / 'AppleVideo.h').write_text('extern "C" int qcom_iris_apple_video_attach(void);\n')
    (w / 'probe.cpp').write_text(r'''
#include <cassert>
#include <cstring>
#include <cstddef>
extern "C" void qcom_iris_video_publish(void);
extern "C" volatile int native_vtpv_stats[4];
static bool ready;
static int legacy, apple, flag=-1, failure;
bool QcomIrisDeviceReady(void) {return ready;}
int PE_parse_boot_argn(const char *s, void *val, size_t n) {
    assert(!strcmp(s,"iris-apple-video") && n==sizeof(unsigned));
    if(flag < 0) return 0;
    *static_cast<unsigned *>(val)=(unsigned)flag;
    return 1;
}
extern "C" int vt_paravirt_attach(void) {++legacy;return failure;}
extern "C" int qcom_iris_apple_video_attach(void) {++apple;return failure;}
int main() {
    for(int power=0;power<=1;power++)
        for(flag=-1;flag<=1;flag++)
            for(failure=0;failure<=1;failure++) {
                ready=power!=0;
                legacy=apple=0;
                native_vtpv_stats[0]=0;
                qcom_iris_video_publish();
#if defined(SHENG_IRIS_APPLE_VIDEO)
                const bool useApple=flag!=0;
#else
                const bool useApple=false;
#endif
                assert(legacy==(ready && !useApple));
                assert(apple==(ready && useApple));
                assert(native_vtpv_stats[0]==(!ready?0:failure?-1:useApple?0:1));
            }
}
''')
    for native in (False, True):
        if os.name=='nt':
            cmd=['cl.exe','/nologo','/std:c++17','/EHsc','/W4','/WX','/I.', '/Fe:test.exe']
            if native: cmd.append('/DSHENG_IRIS_APPLE_VIDEO=1')
        else:
            cmd=['c++','-std=c++17','-Werror','-Wall','-Wextra','-fsanitize=address,undefined','-I.', '-o','test']
            if native: cmd.append('-DSHENG_IRIS_APPLE_VIDEO=1')
        subprocess.run(cmd+[str(device/'package/VideoToolboxProbe.cpp'),'probe.cpp'],cwd=w,check=True)
        subprocess.run([str(w/('test.exe' if os.name=='nt' else 'test'))],cwd=w,check=True)
    print('PASS: 24 codec publication cases, including readiness, fallback and partial failures')
