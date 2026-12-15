#ifndef MESHHARBOR_BRIDGING_HEADER_H
#define MESHHARBOR_BRIDGING_HEADER_H

#include <sys/file.h>
#include "meshharbor_mobile.h"

// Swift on Darwin shadows `flock(int, int)` with `struct flock`; expose a direct inline bridge.
static inline int mh_posix_flock(int fd, int operation) {
    return flock(fd, operation);
}

#endif /* MESHHARBOR_BRIDGING_HEADER_H */
