// SPDX-License-Identifier: BSD-2-Clause-Patent
// macOS: native IOHIDEventService Ambient Light Sensor backed by ADSP SENSORS_PD (0x190).
// CoreBrightness (corebrightnessd / CBHIDEventManager) matches PrimaryUsagePage = 0xFF00 (65280),
// PrimaryUsage = 4, Built-In = true and polls/subscribes to kIOHIDEventTypeAmbientLightSensor (12) events.
#include <IOKit/IOLib.h>
#include <IOKit/IOService.h>
#include <IOKit/IOWorkLoop.h>
#include <IOKit/IOTimerEventSource.h>
#include <IOKit/IOUserClient.h>
#if defined(XNU_TARGET_OS_OSX) && XNU_TARGET_OS_OSX
#include <IOKit/IOMessage.h>
#include <IOKit/pwr_mgt/RootDomain.h>
#endif
#include <libkern/c++/OSBoolean.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSString.h>
#include <kern/clock.h>
#include <mach/mach_time.h>
#include "OriginalHIDEventServiceABI.h"
#include "ShengAlsHidPolicy.h"

// [0] stage (1 init, 2 handleStart, 3 registered, negative fail), [1] active opens, [2] copyEvent calls,
// [3] dispatchEvent calls, [4] setProperties calls, [5] reportIntervalUs, [6] last integer lux, [7] err.
extern "C" volatile int32_t native_als_hid_stats[8] = {};
extern "C" void sheng_als_set_suspended(int) __attribute__((weak_import));

namespace {
volatile uint32_t gAlsHidMilliLux = 150000u;
volatile uint32_t gAlsHidSeq = 0;
volatile uint32_t gAlsSystemAsleep = 0;
IOTimerEventSource *volatile gAlsHidTimer = nullptr;

constexpr uint32_t kUsagePageAppleVendor = 0xFF00u;
constexpr uint32_t kUsageAppleVendorAls = 4u;
constexpr uint32_t kDefaultReportIntervalUs = 250000u;
constexpr uint32_t kMinReportIntervalUs = 50000u;
}  // namespace

class ShengAlsService : public IOHIDEventService {
    OSDeclareDefaultStructors(ShengAlsService)

    IOWorkLoop *alsLoop = nullptr;
    IOTimerEventSource *alsTimer = nullptr;
    OSString *transportStr = nullptr;
    OSString *manufacturerStr = nullptr;
    OSString *productStr = nullptr;
    uint32_t reportIntervalUs = kDefaultReportIntervalUs;
    ShengAlsHidPolicy alsPolicy = {};
    volatile uint32_t forceSync = 0;
    bool stopping = false;
#if defined(XNU_TARGET_OS_OSX) && XNU_TARGET_OS_OSX
    IONotifier *sleepNotifier = nullptr;

    static IOReturn sleepWake(void *target, void *, natural_t message, IOService *, void *, vm_size_t) {
        ShengAlsService *self = static_cast<ShengAlsService *>(target);
        if (message == kIOMessageSystemWillSleep) {
            __atomic_store_n(&gAlsSystemAsleep, 1u, __ATOMIC_RELEASE);
            if (sheng_als_set_suspended) sheng_als_set_suspended(1);
            if (self && self->alsTimer) self->alsTimer->cancelTimeout();
        } else if (message == kIOMessageSystemHasPoweredOn) {
            __atomic_store_n(&gAlsSystemAsleep, 0u, __ATOMIC_RELEASE);
            if (self) __atomic_store_n(&self->forceSync, 1u, __ATOMIC_RELEASE);
            if (sheng_als_set_suspended) sheng_als_set_suspended(0);
            if (self && !self->stopping && self->alsTimer) self->alsTimer->setTimeoutMS(50);
        }
        return kIOReturnSuccess;
    }

    void ensureSleepInterest() {
        if (!sleepNotifier && !stopping && IOService::getPMRootDomain()) {
            sleepNotifier = registerSleepWakeInterest(&ShengAlsService::sleepWake, this, nullptr);
        }
    }
#endif

    static uint64_t nowNs() {
        uint64_t ns = 0;
        absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
        return ns;
    }

    IOHIDEvent *createAlsEventForLux(uint32_t lux) {
        __atomic_store_n(&native_als_hid_stats[6], (int32_t)lux, __ATOMIC_RELAXED);
        return sheng_hid_als_event(mach_absolute_time(), lux, lux, lux, 0u, 0u, 0u);
    }

    IOHIDEvent *createAlsEvent() {
        const uint32_t mlux = __atomic_load_n(&gAlsHidMilliLux, __ATOMIC_RELAXED);
        return createAlsEventForLux((mlux + 500u) / 1000u);
    }

    IOReturn handlePropertyDict(OSDictionary *dict) {
        if (!dict) return kIOReturnBadArgument;
        __atomic_fetch_add(&native_als_hid_stats[4], 1, __ATOMIC_RELAXED);
        bool handled = false;
        if (OSNumber *ri = OSDynamicCast(OSNumber, dict->getObject("ReportInterval"))) {
            uint32_t us = ri->unsigned32BitValue();
            if (us > 0u && us < kMinReportIntervalUs) us = kMinReportIntervalUs;
            __atomic_store_n(&reportIntervalUs, us, __ATOMIC_RELAXED);
            __atomic_store_n(&native_als_hid_stats[5], (int32_t)us, __ATOMIC_RELAXED);
            setProperty("ReportInterval", (unsigned long long)us, 32);
            if (us > 0u && !stopping && alsTimer) alsTimer->setTimeoutUS(1);
            handled = true;
        }
        if (dict->getObject("BatchInterval")) handled = true;
        return handled ? kIOReturnSuccess : kIOReturnUnsupported;
    }

    void tick() {
        if (stopping) return;
#if defined(XNU_TARGET_OS_OSX) && XNU_TARGET_OS_OSX
        ensureSleepInterest();
#endif
        if (__atomic_load_n(&gAlsSystemAsleep, __ATOMIC_ACQUIRE) != 0u) return;
        const uint32_t ri = __atomic_load_n(&reportIntervalUs, __ATOMIC_RELAXED);
        if (ri == 0u) return;

        const uint32_t mlux = __atomic_load_n(&gAlsHidMilliLux, __ATOMIC_ACQUIRE);
        const uint64_t ns = nowNs();
        const bool clientActive = __atomic_load_n(&native_als_hid_stats[1], __ATOMIC_RELAXED) > 0 ||
                                  __atomic_load_n(&native_als_hid_stats[2], __ATOMIC_RELAXED) > 0;
        const bool sync = __atomic_exchange_n(&forceSync, 0u, __ATOMIC_ACQ_REL) != 0u;
        const ShengAlsHidDecision dec = sheng_als_hid_policy_eval(&alsPolicy, mlux, ns, ri, clientActive, sync);
        if (dec.should_dispatch) {
            if (IOHIDEvent *ev = createAlsEventForLux(dec.dispatch_lux)) {
                dispatchEvent(ev, 0u);
                ev->release();
                __atomic_fetch_add(&native_als_hid_stats[3], 1, __ATOMIC_RELAXED);
            }
        }
        if (dec.next_timeout_ms > 0u && alsTimer) {
            alsTimer->setTimeoutMS(dec.next_timeout_ms);
        }
    }

    static void timerFired(OSObject *owner, IOTimerEventSource *) {
        if (ShengAlsService *self = OSDynamicCast(ShengAlsService, owner)) self->tick();
    }

public:
    IOWorkLoop *getWorkLoop() const override { return alsLoop; }
    OSString *getTransport() override { return transportStr; }
    OSString *getManufacturer() override { return manufacturerStr; }
    OSString *getProduct() override { return productStr; }
    UInt32 getVendorID() override { return 0x05ACu; }
    UInt32 getProductID() override { return 0x0000u; }
    UInt32 getLocationID() override { return 0u; }
    UInt32 getPrimaryUsagePage() override { return kUsagePageAppleVendor; }
    UInt32 getPrimaryUsage() override { return kUsageAppleVendorAls; }
    UInt32 getReportInterval() override { return __atomic_load_n(&reportIntervalUs, __ATOMIC_RELAXED); }

    bool handleStart(IOService *provider) override {
        if (!IOHIDEventService::handleStart(provider)) {
            __atomic_store_n(&native_als_hid_stats[7], -10, __ATOMIC_RELAXED);
            return false;
        }
        alsLoop = IOWorkLoop::workLoop();
        alsTimer = IOTimerEventSource::timerEventSource(this, &ShengAlsService::timerFired);
        transportStr = OSString::withCString("I2C");
        manufacturerStr = OSString::withCString("Apple Inc.");
        productStr = OSString::withCString("Ambient Light Sensor");
        if (!alsLoop || !alsTimer || !transportStr || !manufacturerStr || !productStr) {
            __atomic_store_n(&native_als_hid_stats[7], -11, __ATOMIC_RELAXED);
            return false;
        }
        if (alsLoop->addEventSource(alsTimer) != kIOReturnSuccess) {
            __atomic_store_n(&native_als_hid_stats[7], -12, __ATOMIC_RELAXED);
            return false;
        }
        setProperty("Built-In", kOSBooleanTrue);
        setProperty("DisplayIntegrated", kOSBooleanTrue);
        setProperty("ReportInterval", (unsigned long long)reportIntervalUs, 32);
        setProperty("BatchInterval", 0ULL, 32);
        setProperty("Orientation", 1ULL, 32);
        setProperty("Placement", 1ULL, 32);
        setProperty("SensorSurfaceDescriptor", 0ULL, 32);
        setProperty("ALSSensorType", 1ULL, 32);
        __atomic_store_n(&native_als_hid_stats[5], (int32_t)reportIntervalUs, __ATOMIC_RELAXED);
        __atomic_store_n(&gAlsHidTimer, alsTimer, __ATOMIC_RELEASE);
#if defined(XNU_TARGET_OS_OSX) && XNU_TARGET_OS_OSX
        ensureSleepInterest();
#endif
        __atomic_store_n(&native_als_hid_stats[0], 2, __ATOMIC_RELEASE);
        return true;
    }

    void handleStop(IOService *provider) override {
        stopping = true;
        __atomic_store_n(&gAlsHidTimer, nullptr, __ATOMIC_RELEASE);
#if defined(XNU_TARGET_OS_OSX) && XNU_TARGET_OS_OSX
        if (sleepNotifier) { sleepNotifier->remove(); sleepNotifier = nullptr; }
#endif
        if (alsTimer) alsTimer->cancelTimeout();
        IOHIDEventService::handleStop(provider);
    }

    void free() override {
        __atomic_store_n(&gAlsHidTimer, nullptr, __ATOMIC_RELEASE);
#if defined(XNU_TARGET_OS_OSX) && XNU_TARGET_OS_OSX
        if (sleepNotifier) { sleepNotifier->remove(); sleepNotifier = nullptr; }
#endif
        if (alsLoop && alsTimer) alsLoop->removeEventSource(alsTimer);
        OSSafeReleaseNULL(alsTimer);
        OSSafeReleaseNULL(alsLoop);
        OSSafeReleaseNULL(transportStr);
        OSSafeReleaseNULL(manufacturerStr);
        OSSafeReleaseNULL(productStr);
        IOHIDEventService::free();
    }

    bool handleOpen(IOService *client, IOOptionBits options, void *argument) override {
        if (!IOHIDEventService::handleOpen(client, options, argument)) return false;
        __atomic_fetch_add(&native_als_hid_stats[1], 1, __ATOMIC_RELAXED);
        __atomic_store_n(&forceSync, 1u, __ATOMIC_RELEASE);
        if (!stopping && alsTimer) alsTimer->setTimeoutMS(20);
        return true;
    }

    void handleClose(IOService *client, IOOptionBits options) override {
        const int32_t cur = __atomic_load_n(&native_als_hid_stats[1], __ATOMIC_RELAXED);
        if (cur > 0) __atomic_fetch_sub(&native_als_hid_stats[1], 1, __ATOMIC_RELAXED);
        IOHIDEventService::handleClose(client, options);
    }

    IOHIDEvent *copyEvent(IOHIDEventType type, IOHIDEvent *matching, IOOptionBits options) override {
        if ((uint32_t)type != (uint32_t)kIOHIDEventTypeAmbientLightSensor) {
            return IOHIDEventService::copyEvent(type, matching, options);
        }
        __atomic_fetch_add(&native_als_hid_stats[2], 1, __ATOMIC_RELAXED);
        if (!alsPolicy.has_sent && !stopping && alsTimer) alsTimer->setTimeoutMS(50);
        return createAlsEvent();
    }

#if SHENG_ALS_HAS_COPY_MATCHING_EVENT
    IOHIDEvent *copyMatchingEvent(OSDictionary *matching) override {
        OSNumber *evtType = matching ? OSDynamicCast(OSNumber, matching->getObject("EventType")) : nullptr;
        if (!evtType || evtType->unsigned32BitValue() == (uint32_t)kIOHIDEventTypeAmbientLightSensor) {
            __atomic_fetch_add(&native_als_hid_stats[2], 1, __ATOMIC_RELAXED);
            if (!alsPolicy.has_sent && !stopping && alsTimer) alsTimer->setTimeoutMS(50);
            return createAlsEvent();
        }
        return IOHIDEventService::copyMatchingEvent(matching);
    }
#endif

    IOReturn setProperties(OSObject *properties) override {
        OSDictionary *dict = OSDynamicCast(OSDictionary, properties);
        const IOReturn local = handlePropertyDict(dict);
        const IOReturn base = IOHIDEventService::setProperties(properties);
        return (local == kIOReturnSuccess && base == kIOReturnUnsupported) ? kIOReturnSuccess : base;
    }

#if SHENG_ALS_HAS_SET_PROPERTIES_FOR_CLIENT
    IOReturn setPropertiesForClient(OSObject *properties, void *clientContext) override {
        OSDictionary *dict = OSDynamicCast(OSDictionary, properties);
        const IOReturn local = handlePropertyDict(dict);
        const IOReturn base = IOHIDEventService::setPropertiesForClient(properties, clientContext);
        return (local == kIOReturnSuccess && base == kIOReturnUnsupported) ? kIOReturnSuccess : base;
    }
#endif
};
OSDefineMetaClassAndStructors(ShengAlsService, IOHIDEventService)

extern "C" void sheng_als_hid_sample(uint32_t milli_lux) {
    __atomic_store_n(&gAlsHidMilliLux, milli_lux, __ATOMIC_RELAXED);
    __atomic_fetch_add(&gAlsHidSeq, 1u, __ATOMIC_RELEASE);
    if (__atomic_load_n(&gAlsSystemAsleep, __ATOMIC_ACQUIRE) != 0u) return;
    if (IOTimerEventSource *timer = __atomic_load_n(&gAlsHidTimer, __ATOMIC_ACQUIRE)) {
        timer->setTimeoutUS(1);
    }
}

extern "C" bool sheng_als_service_start(IOService *provider) {
    if (!provider) {
        __atomic_store_n(&native_als_hid_stats[0], -1, __ATOMIC_RELEASE);
        return false;
    }
    ShengAlsService *service = OSTypeAlloc(ShengAlsService);
    if (!service || !service->init()) {
        if (service) service->release();
        __atomic_store_n(&native_als_hid_stats[0], -2, __ATOMIC_RELEASE);
        return false;
    }
    __atomic_store_n(&native_als_hid_stats[0], 1, __ATOMIC_RELEASE);
    if (!service->attach(provider)) {
        service->release();
        __atomic_store_n(&native_als_hid_stats[0], -3, __ATOMIC_RELEASE);
        return false;
    }
    if (!service->start(provider)) {
        service->detach(provider);
        service->release();
        __atomic_store_n(&native_als_hid_stats[0], -4, __ATOMIC_RELEASE);
        return false;
    }
    __atomic_store_n(&native_als_hid_stats[0], 3, __ATOMIC_RELEASE);
    service->release();
    return true;
}
