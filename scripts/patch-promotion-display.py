#!/usr/bin/env python3
"""Patch UniXNU GopFramebuffer/NativeLegacyDisplay.cpp for compositor-layer ProMotion.

Publishes adaptive refresh bounds (24-120 Hz by default via vsync=120 + vsync-min=24)
in IOMFBDisplayRefresh and selectable TimingElements (120 Hz ProMotion, 60 Hz, 48 Hz)
without adding any virtual methods to NativeLegacyDisplay (preserving exact vtable ABI).
"""
from __future__ import annotations

import sys
from pathlib import Path

MARKER = "NATIVE_LEGACY_PROMOTION_PATCHED"

PATCHES: list[tuple[str, str, str]] = [
    (
        "remove unused kDisplayTimingID",
        "static constexpr uint64_t kDisplayColorID=100,kDisplayTimingID=1000;",
        """static constexpr uint64_t kDisplayColorID=100;
extern "C" {
volatile uint32_t native_legacy_active_max_hz=120,native_legacy_active_min_hz=24;
volatile uint32_t native_legacy_icc_stats[4]={};
volatile uint8_t native_legacy_icc_block51_sample[64]={};
}""",
    ),
    (
        "member refresh mode state & helpers",
        "    unsigned vsyncHz=0;\n    bool vsyncArmed=false,gopVsyncPll=false,gopLatch2Stage=false,latchCoarseWake=false;",
        """    unsigned vsyncHz=0;
    bool vsyncArmed=false,gopVsyncPll=false,gopLatch2Stage=false,latchCoarseWake=false;
    // NATIVE_LEGACY_PROMOTION_PATCHED: compositor-layer ProMotion (adaptive refresh pacing).
    struct RefreshMode {
        uint32_t timingID;
        uint32_t score;
        unsigned maxHz;
        unsigned minHz;
        bool fixed;
    };
    static constexpr unsigned kMaxRefreshModes=4;
    RefreshMode refreshModes[kMaxRefreshModes]={};
    unsigned refreshModeCount=0;
    uint32_t activeTimingID=1000;
    unsigned activeMaxHz=0,activeMinHz=0;
    bool activeRefreshFixed=false;
    void initRefreshModes() {
        unsigned panelHz=native_legacy_refresh_hz();
        if(!panelHz || panelHz>240)panelHz=60;
        unsigned locked=0;PE_parse_boot_argn("vsync-fixed",&locked,sizeof(locked));
        unsigned minHz=24;PE_parse_boot_argn("vsync-min",&minHz,sizeof(minHz));
        if(minHz<10)minHz=10;
        if(minHz>panelHz)minHz=panelHz;
        refreshModeCount=0;
        const bool adaptive=(locked!=1) && (panelHz>60) && (minHz<panelHz);
        refreshModes[refreshModeCount++]={1000u,1000u,panelHz,adaptive?minHz:panelHz,!adaptive};
        if(adaptive) {
            if(panelHz>60)refreshModes[refreshModeCount++]={1001u,900u,60u,60u,true};
            if(panelHz>48 && minHz<=48)refreshModes[refreshModeCount++]={1002u,800u,48u,48u,true};
        }
        activeTimingID=refreshModes[0].timingID;
        activeMaxHz=refreshModes[0].maxHz;
        activeMinHz=refreshModes[0].minHz;
        activeRefreshFixed=refreshModes[0].fixed;
        __atomic_store_n(&native_legacy_active_max_hz,activeMaxHz,__ATOMIC_RELAXED);
        __atomic_store_n(&native_legacy_active_min_hz,activeMinHz,__ATOMIC_RELAXED);
    }
    const RefreshMode *findRefreshMode(uint32_t timingID) const {
        for(unsigned i=0;i<refreshModeCount;++i)if(refreshModes[i].timingID==timingID)return &refreshModes[i];
        return nullptr;
    }""",
    ),
    (
        "registerService refresh property init",
        "        unsigned hz=native_legacy_refresh_hz();\n"
        "        if(primary && hz>60 && hz<=240)native_legacy_set_refresh_properties(this);",
        "        unsigned hz=native_legacy_refresh_hz();\n"
        "        if(primary && hz>=24 && hz<=240){if(!refreshModeCount)initRefreshModes();native_legacy_set_refresh_properties(this);}",
    ),
    (
        "getRefreshAttributes adaptive & discrete mode support",
        """    bool getRefreshAttributes(uint64_t *words,bool fixed) override {
        if(!IOMobileFramebufferLegacy::getRefreshAttributes(words,fixed) || !words)return false;
        unsigned hz=native_legacy_refresh_hz();
        if(hz<=60 || hz>240)return true;
        unsigned locked=0;PE_parse_boot_argn("vsync-fixed",&locked,sizeof(locked));
        const uint64_t interval=(1ull<<32)/hz;
        uint64_t machTime=0;nanoseconds_to_absolutetime(interval*1000000000ull>>32,&machTime);
        words[0]=interval;words[1]=machTime;
        if(fixed || locked==1){words[2]=interval;words[3]=machTime;}
        native_legacy_vsync_observed(5,hz);
        return true;
    }""",
        """    bool getRefreshAttributes(uint64_t *words,bool fixed) override {
        if(!IOMobileFramebufferLegacy::getRefreshAttributes(words,fixed) || !words)return false;
        if(!refreshModeCount)initRefreshModes();
        unsigned maxHz=activeMaxHz?activeMaxHz:native_legacy_refresh_hz();
        if(!maxHz || maxHz>240)return true;
        unsigned minHz=activeMinHz?activeMinHz:maxHz;
        unsigned locked=0;PE_parse_boot_argn("vsync-fixed",&locked,sizeof(locked));
        const bool forceFixed=fixed || (locked==1) || activeRefreshFixed || (minHz>=maxHz);
        if(forceFixed)minHz=maxHz;
        const uint64_t minInterval=(1ull<<32)/maxHz;
        uint64_t minMachTime=0;nanoseconds_to_absolutetime((minInterval*1000000000ull)>>32,&minMachTime);
        const uint64_t maxInterval=forceFixed?minInterval:((1ull<<32)/minHz);
        uint64_t maxMachTime=minMachTime;
        if(!forceFixed)nanoseconds_to_absolutetime((maxInterval*1000000000ull)>>32,&maxMachTime);
        words[0]=minInterval;words[1]=minMachTime;
        words[2]=maxInterval;words[3]=maxMachTime;
        words[4]=0;words[5]=0;
        native_legacy_vsync_observed(5,maxHz);
        return true;
    }""",
    ),
    (
        "publishDisplayAttributes multi-refresh TimingElements",
        """    bool publishDisplayAttributes(uint32_t width,uint32_t height) {
        unsigned hz=60;PE_parse_boot_argn("vsync",&hz,sizeof(hz));if(!hz || hz>240)hz=60;
        uint8_t timingData[80]={};
        uint32_t hTotal=width+160,vTotal=height+23;
        auto word=[&](unsigned offset,uint32_t value){memcpy(timingData+offset,&value,4);};
        word(4,hTotal);word(8,width);word(12,32);word(16,80);word(20,48);word(28,1);
        word(36,vTotal);word(40,height);word(44,6);word(48,14);word(52,3);word(56,hz<<16);
        word(68,(uint32_t)((uint64_t)hTotal*vTotal*hz));
        OSObject *timing=native_legacy_ioav_timing(timingData,2,4);
        OSObject *color=native_legacy_ioav_color(2,8,0,0,0,16,false,nullptr,nullptr,nullptr,nullptr);
        OSDictionary *attributes=OSDictionary::withCapacity(16),*product=OSDictionary::withCapacity(8),*chromaticity=OSDictionary::withCapacity(3);
        OSDictionary *white=point(20493,21561),*transport=OSDictionary::withCapacity(2),*source=OSDictionary::withCapacity(5),*scaling=OSDictionary::withCapacity(2);
        OSArray *colors=OSArray::withCapacity(1),*timings=OSArray::withCapacity(1),*timingColors=OSArray::withCapacity(1);
        bool done=false;
        do {
            if(!timing || !color || !attributes || !product || !chromaticity || !white || !transport || !source || !scaling ||
               !colors || !timings || !timingColors)break;
            auto ident=[](OSObject *element,uint64_t id){
                auto base=reinterpret_cast<uint8_t *>(element);uint32_t score=(uint32_t)id;
                memcpy(base+kIOAVElementID,&id,8);memcpy(base+kIOAVElementScore,&score,4);
            };
            ident(color,kDisplayColorID);ident(timing,kDisplayTimingID);
            if(!colors->setObject(color) || !timingColors->setObject(color) || !timings->setObject(timing))break;
            native_legacy_ioav_timing_colors(timing,timingColors);
            if(!putString(product,"ManufacturerID","UNX") || !putNumber(product,"ProductID",0) || !putNumber(product,"SerialNumber",0) ||
               !putString(product,"ProductName","UniXNU Display"))break;
            if(!putPoint(chromaticity,"Red",41943,21627) || !putPoint(chromaticity,"Green",19661,39322) ||
               !putPoint(chromaticity,"Blue",9830,3932) || !putNumber(white,"Gamma",144179))break;
            if(!attributes->setObject("SupportsPQEOTF",kOSBooleanFalse) || !attributes->setObject("ProductAttributes",product) ||
               !attributes->setObject("Chromaticity",chromaticity) || !attributes->setObject("DefaultColorSpaceIsSRGB",kOSBooleanFalse) ||
               !attributes->setObject("DefaultWhitePoint",white) || !attributes->setObject("SupportsStandby",kOSBooleanTrue) ||
               !putNumber(attributes,"ContinuousFrequencySupport",3) ||
               !putNumber(attributes,"NativeFormatHorizontalPixels",width) || !putNumber(attributes,"NativeFormatVerticalPixels",height) ||
               !putNumber(attributes,"PreciseAspectRatio",((uint64_t)width<<16)/height))break;
            uint32_t pitch=0;
            if(getDotPitch(&pitch)==kIOReturnSuccess && pitch) {
                // Dot pitch in dots per inch; image size in centimetres.
                if(!putNumber(attributes,"MaxHorizontalImageSize",(width*254ULL/pitch+50)/100) ||
                   !putNumber(attributes,"MaxVerticalImageSize",(height*254ULL/pitch+50)/100))break;
            }
            if(!putString(transport,"Upstream","Other") || !putString(transport,"Downstream","Other"))break;
            if(!putNumber(source,"MaxSrcBufferWidth",16384) || !putNumber(source,"MaxSrcBufferHeight",16384) ||
               !putNumber(source,"MaxSrcRectWidth",8192) || !putNumber(source,"MaxSrcRectTotal",0) ||
               !putNumber(source,"IOMFBMaxCompressedSizeInBytes",0))break;
            if(!putNumber(scaling,"RGBLayer_MinScaleFraction",4) || !putNumber(scaling,"RGBLayer_MaxScale",4))break;
            done=setProperty("DisplayAttributes",attributes) && setProperty("Transport",transport) && setProperty("ColorElements",colors) &&
                 setProperty("TimingElements",timings) && setProperty("IOMFBMaxSrcPixels",source) && setProperty("IOMFBScalingLimits",scaling);
        } while(false);
        OSSafeReleaseNULL(attributes);OSSafeReleaseNULL(product);OSSafeReleaseNULL(chromaticity);OSSafeReleaseNULL(white);
        OSSafeReleaseNULL(transport);OSSafeReleaseNULL(source);OSSafeReleaseNULL(scaling);OSSafeReleaseNULL(colors);
        OSSafeReleaseNULL(timings);OSSafeReleaseNULL(timingColors);OSSafeReleaseNULL(color);OSSafeReleaseNULL(timing);
        return done;
    }""",
        """    bool publishDisplayAttributes(uint32_t width,uint32_t height) {
        initRefreshModes();
        OSObject *color=native_legacy_ioav_color(2,8,0,0,0,16,false,nullptr,nullptr,nullptr,nullptr);
        OSDictionary *attributes=OSDictionary::withCapacity(20),*product=OSDictionary::withCapacity(8),*chromaticity=OSDictionary::withCapacity(3);
        OSDictionary *white=point(20493,21561),*transport=OSDictionary::withCapacity(2),*source=OSDictionary::withCapacity(5),*scaling=OSDictionary::withCapacity(2);
        OSArray *colors=OSArray::withCapacity(1),*timings=OSArray::withCapacity(refreshModeCount?refreshModeCount:1),*timingColors=OSArray::withCapacity(1);
        bool done=false;
        do {
            if(!color || !attributes || !product || !chromaticity || !white || !transport || !source || !scaling ||
               !colors || !timings || !timingColors || !refreshModeCount)break;
            auto ident=[](OSObject *element,uint64_t id,uint32_t score){
                auto base=reinterpret_cast<uint8_t *>(element);
                memcpy(base+kIOAVElementID,&id,8);memcpy(base+kIOAVElementScore,&score,4);
            };
            ident(color,kDisplayColorID,(uint32_t)kDisplayColorID);
            if(!colors->setObject(color) || !timingColors->setObject(color))break;
            const uint32_t hTotal=width+160,vTotal=height+23;
            bool timingsOK=true;
            for(unsigned i=0;i<refreshModeCount;++i) {
                const unsigned modeHz=refreshModes[i].maxHz;
                uint8_t timingData[80]={};
                auto word=[&](unsigned offset,uint32_t value){memcpy(timingData+offset,&value,4);};
                word(4,hTotal);word(8,width);word(12,32);word(16,80);word(20,48);word(28,1);
                word(36,vTotal);word(40,height);word(44,6);word(48,14);word(52,3);word(56,modeHz<<16);
                word(68,(uint32_t)((uint64_t)hTotal*vTotal*modeHz));
                OSObject *t=native_legacy_ioav_timing(timingData,2,4);
                if(!t){timingsOK=false;break;}
                ident(t,refreshModes[i].timingID,refreshModes[i].score);
                native_legacy_ioav_timing_colors(t,timingColors);
                const bool added=timings->setObject(t);
                OSSafeReleaseNULL(t);
                if(!added){timingsOK=false;break;}
            }
            if(!timingsOK)break;
            if(!putString(product,"ManufacturerID","UNX") || !putNumber(product,"ProductID",0) || !putNumber(product,"SerialNumber",0) ||
               !putString(product,"ProductName","UniXNU Display"))break;
            if(!putPoint(chromaticity,"Red",41943,21627) || !putPoint(chromaticity,"Green",19661,39322) ||
               !putPoint(chromaticity,"Blue",9830,3932) || !putNumber(white,"Gamma",144179))break;
            if(!attributes->setObject("SupportsPQEOTF",kOSBooleanFalse) || !attributes->setObject("ProductAttributes",product) ||
               !attributes->setObject("Chromaticity",chromaticity) || !attributes->setObject("DefaultColorSpaceIsSRGB",kOSBooleanFalse) ||
               !attributes->setObject("DefaultWhitePoint",white) || !attributes->setObject("SupportsStandby",kOSBooleanTrue) ||
               !putNumber(attributes,"ContinuousFrequencySupport",3) ||
               !putNumber(attributes,"NativeFormatHorizontalPixels",width) || !putNumber(attributes,"NativeFormatVerticalPixels",height) ||
               !putNumber(attributes,"PreciseAspectRatio",((uint64_t)width<<16)/height))break;
            const bool vrr=!refreshModes[0].fixed && refreshModes[0].minHz<refreshModes[0].maxHz;
            if(!attributes->setObject("SupportsVariableRefreshRate",vrr?kOSBooleanTrue:kOSBooleanFalse))break;
            if(vrr && (!putNumber(attributes,"MinimumVariableRefreshRate",(uint64_t)refreshModes[0].minHz<<16) ||
                       !putNumber(attributes,"MaximumVariableRefreshRate",(uint64_t)refreshModes[0].maxHz<<16)))break;
            uint32_t pitch=0;
            if(getDotPitch(&pitch)==kIOReturnSuccess && pitch) {
                // Dot pitch in dots per inch; image size in centimetres.
                if(!putNumber(attributes,"MaxHorizontalImageSize",(width*254ULL/pitch+50)/100) ||
                   !putNumber(attributes,"MaxVerticalImageSize",(height*254ULL/pitch+50)/100))break;
            }
            if(!putString(transport,"Upstream","Other") || !putString(transport,"Downstream","Other"))break;
            if(!putNumber(source,"MaxSrcBufferWidth",16384) || !putNumber(source,"MaxSrcBufferHeight",16384) ||
               !putNumber(source,"MaxSrcRectWidth",8192) || !putNumber(source,"MaxSrcRectTotal",0) ||
               !putNumber(source,"IOMFBMaxCompressedSizeInBytes",0))break;
            if(!putNumber(scaling,"RGBLayer_MinScaleFraction",4) || !putNumber(scaling,"RGBLayer_MaxScale",4))break;
            done=setProperty("DisplayAttributes",attributes) && setProperty("Transport",transport) && setProperty("ColorElements",colors) &&
                 setProperty("TimingElements",timings) && setProperty("IOMFBMaxSrcPixels",source) && setProperty("IOMFBScalingLimits",scaling);
        } while(false);
        OSSafeReleaseNULL(attributes);OSSafeReleaseNULL(product);OSSafeReleaseNULL(chromaticity);OSSafeReleaseNULL(white);
        OSSafeReleaseNULL(transport);OSSafeReleaseNULL(source);OSSafeReleaseNULL(scaling);OSSafeReleaseNULL(colors);
        OSSafeReleaseNULL(timings);OSSafeReleaseNULL(timingColors);OSSafeReleaseNULL(color);
        return done;
    }""",
    ),
    (
        "setDigitalOutMode refresh mode switching",
        """    IOReturn setDigitalOutMode(uint32_t colorID,uint32_t timingID) override {
        if(colorID!=kDisplayColorID || timingID!=kDisplayTimingID)return kIOReturnBadArgument;
        uint32_t width=0,height=0;getDisplayDimensions(&width,&height);
        setProperty("DisplayWidth",width,32);setProperty("DisplayHeight",height,32);setProperty("DPTimingModeId",timingID,32);
        return kIOReturnSuccess;
    }""",
        """    IOReturn setDigitalOutMode(uint32_t colorID,uint32_t timingID) override {
        if(!refreshModeCount)initRefreshModes();
        const RefreshMode *mode=findRefreshMode(timingID);
        if(colorID!=kDisplayColorID || !mode)return kIOReturnBadArgument;
        activeTimingID=mode->timingID;
        activeMaxHz=mode->maxHz;
        activeMinHz=mode->minHz;
        activeRefreshFixed=mode->fixed;
        __atomic_store_n(&native_legacy_active_max_hz,activeMaxHz,__ATOMIC_RELAXED);
        __atomic_store_n(&native_legacy_active_min_hz,activeMinHz,__ATOMIC_RELAXED);
        uint32_t width=0,height=0;getDisplayDimensions(&width,&height);
        setProperty("DisplayWidth",width,32);setProperty("DisplayHeight",height,32);setProperty("DPTimingModeId",activeTimingID,32);
        native_legacy_set_refresh_properties(this);
        return kIOReturnSuccess;
    }
    IOReturn setBlock(task_t,uint32_t,uint32_t blockType,const uint64_t *,uint32_t,const uint8_t *bytes,unsigned long byteCount) override {
        // Accept WindowServer ICC matrix (51) and ICC curve (52) blocks; base slot 332 is an unsupported stub (0xE00002C7).
        if(blockType==51u || blockType==52u) {
            if(!bytes || !byteCount)return kIOReturnBadArgument;
            if(blockType==51u) {
                __atomic_fetch_add(&native_legacy_icc_stats[0],1u,__ATOMIC_RELAXED);
                __atomic_store_n(&native_legacy_icc_stats[1],byteCount>0xfffffffful?0xffffffffu:(uint32_t)byteCount,__ATOMIC_RELAXED);
                const unsigned long n=byteCount<sizeof(native_legacy_icc_block51_sample)?byteCount:sizeof(native_legacy_icc_block51_sample);
                for(unsigned long i=0;i<n;++i)native_legacy_icc_block51_sample[i]=bytes[i];
            } else {
                __atomic_fetch_add(&native_legacy_icc_stats[2],1u,__ATOMIC_RELAXED);
                __atomic_store_n(&native_legacy_icc_stats[3],byteCount>0xfffffffful?0xffffffffu:(uint32_t)byteCount,__ATOMIC_RELAXED);
            }
            return kIOReturnSuccess;
        }
        return kIOReturnUnsupported;
    }""",
    ),
]


def patch_file(path: Path) -> bool:
    """Apply compositor-layer ProMotion patches idempotently. Returns True if modified."""
    src = path.read_text()
    if MARKER in src:
        print(f"Already patched: {path}")
        return False

    for name, old, new in PATCHES:
        count = src.count(old)
        if count != 1:
            raise RuntimeError(
                f"Patch anchor '{name}' matched {count} times (expected 1) in {path}"
            )
        src = src.replace(old, new, 1)

    path.write_text(src)
    print(f"Patched compositor-layer ProMotion into {path}")
    return True


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(f"Usage: {argv[0]} <path/to/NativeLegacyDisplay.cpp>", file=sys.stderr)
        return 2
    target = Path(argv[1])
    if not target.is_file():
        print(f"File not found: {target}", file=sys.stderr)
        return 1
    patch_file(target)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
