// SPDX-License-Identifier: BSD-2-Clause-Patent
// In-memory state transitions only. This test has no connection to the real keystore.
#include <assert.h>
#include <stdio.h>
#include "AssociationPolicy.h"
typedef struct {
    Snapshot reads[3];
    int owner_calls, fail_owner_at, confirms, auth_calls, write_calls, wipes, queries;
    bool cancel, reject, io_fail;
} Mock;
static bool self(void *p) {
    Mock *m=p;
    ++m->owner_calls;
    return m->owner_calls!=m->fail_owner_at;
}
static Snapshot read_mock(void *p) {
    Mock *m=p;
    assert(m->queries<3);
    return m->reads[m->queries++];
}
static bool consent(void *p) {
    Mock *m=p;
    ++m->confirms;
    return !m->cancel;
}
static bool validate(void *p) {
    Mock *m=p;
    assert(m->confirms==1);
    ++m->auth_calls;
    return !m->reject;
}
static bool send_mock(void *p) {
    Mock *m=p;
    assert(m->queries==2 && m->auth_calls==1 && m->owner_calls==2 && !m->reject && !m->cancel);
    assert(!m->wipes && !m->write_calls);
    ++m->write_calls;
    return !m->io_fail;
}
static void cleanup(void *p) { Mock *m=p; ++m->wipes; }
static int cases;
static void expect(Mock m, Result want, int auth, int sends) {
    Operations ops={self,read_mock,consent,validate,send_mock,cleanup};
    assert(run_association(&ops,&m)==want);
    assert(m.auth_calls==auth && m.wipes==auth && m.write_calls==sends);
    if (want==ResultAlready || want==ResultOwner || want==ResultCheck) assert(!m.confirms);
    ++cases;
}
int main(void) {
    Snapshot fresh={true,6,DiskMissing}, bound={true,4,DiskPresent};
    Mock m={0}; m.reads[0]=fresh; m.reads[1]=fresh; m.reads[2]=bound;
    expect(m,ResultOK,1,1);
    Mock x=m; x.fail_owner_at=1; expect(x,ResultOwner,0,0);
    x=m; x.fail_owner_at=2; expect(x,ResultChanged,1,0);
    x=m; x.cancel=true; expect(x,ResultCancel,0,0);
    x=m; x.reject=true; expect(x,ResultAuthentication,1,0);
    x=m; x.io_fail=true; expect(x,ResultUncertain,1,1);
    x=m; x.reads[0]=bound; expect(x,ResultAlready,0,0);
    x=m; x.reads[0].queried=false; expect(x,ResultCheck,0,0);
    x=m; x.reads[1].queried=false; expect(x,ResultChanged,1,0);
    x=m; x.reads[2].queried=false; expect(x,ResultUncertain,1,1);
    for (int disk=DiskUnknown; disk<=DiskPresent; ++disk) {
        for (uint64_t f=0; f<64; ++f) {
            Snapshot test={true,f,(Disk)disk};
            if (disk!=DiskMissing || f!=6) {
                x=m; x.reads[0]=test;
                expect(x,disk==DiskPresent && !(f&2) && (f & ~UINT64_C(0x17))==0 ? ResultAlready : ResultCheck,0,0);
                x=m; x.reads[1]=test; expect(x,ResultChanged,1,0);
            }
            if (disk!=DiskPresent || f!=4) {
                x=m; x.reads[2]=test;
                expect(x,ResultUncertain,1,1);
            }
        }
    }
    printf("PASS: %d owner, status, authentication, consent, persistence and retry checks\n", cases);
    return 0;
}
