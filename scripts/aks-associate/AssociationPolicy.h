// SPDX-License-Identifier: BSD-2-Clause-Patent
// First association for the original sheng owner. No change/reset/remove path.
#ifndef SHENG_ASSOCIATION_POLICY_H
#define SHENG_ASSOCIATION_POLICY_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum { AKS_LOCKED = 1, AKS_NO_PIN = 2, AKS_UNLOCKED_ONCE = 4, AKS_BIO_WINDOW = 16,
       AKS_FIRST_OWNER = 501, AKS_MAX_INPUT = 256 };
typedef enum { DiskUnknown, DiskMissing, DiskPresent } Disk;
typedef enum { Unavailable, Existing, FirstUse, NeedsReview } State;
typedef struct { bool queried; uint64_t flags; Disk disk; } Snapshot;
typedef struct {
    bool (*current_owner)(void *);
    Snapshot (*query)(void *);
    bool (*confirm)(void *);
    bool (*authenticate)(void *);
    bool (*associate)(void *);
    void (*finish)(void *);
} Operations;
typedef enum {
    ResultOK, ResultOwner, ResultAlready, ResultCheck, ResultCancel,
    ResultAuthentication, ResultChanged, ResultUncertain
} Result;

static inline State classify(Snapshot s) {
    if (!s.queried || s.disk == DiskUnknown) return Unavailable;
    if (s.flags & ~(uint64_t)(AKS_LOCKED | AKS_NO_PIN | AKS_UNLOCKED_ONCE | AKS_BIO_WINDOW)) return NeedsReview;
    if ((s.flags & AKS_NO_PIN) == 0)
        return s.disk == DiskPresent ? Existing : NeedsReview;
    // A partially provisioned file, transient lock or unknown flags require review.
    if (s.disk == DiskMissing && s.flags == (AKS_NO_PIN | AKS_UNLOCKED_ONCE)) return FirstUse;
    return NeedsReview;
}
static inline bool ready_after_commit(Snapshot s) {
    return s.queried && s.disk == DiskPresent && s.flags == AKS_UNLOCKED_ONCE;
}
static inline Result run_association(const Operations *ops, void *ctx) {
    if (!ops->current_owner(ctx)) return ResultOwner;
    State state = classify(ops->query(ctx));
    if (state == Existing) return ResultAlready;
    if (state != FirstUse) return ResultCheck;
    if (!ops->confirm(ctx)) return ResultCancel;
    Result outcome = ResultAuthentication;
    if (ops->authenticate(ctx)) {
        // Recheck the current console login and bag immediately before the one permitted write.
        if (!ops->current_owner(ctx) || classify(ops->query(ctx)) != FirstUse)
            outcome = ResultChanged;
        else
            outcome = ops->associate(ctx) ? ResultOK : ResultUncertain;
    }
    ops->finish(ctx);
    if (outcome == ResultOK && !ready_after_commit(ops->query(ctx))) return ResultUncertain;
    return outcome;
}
#endif
