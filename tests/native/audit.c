/* Own-task ABI check only; no NetworkExtension provider or network changes. */
#include <bsm/libbsm.h>
#include <mach/mach.h>
#include <mach/task_info.h>
#include <stdio.h>
#include <unistd.h>

_Static_assert(sizeof(audit_token_t) == 32, "Unexpected audit token ABI");

int main(void) {
    pid_t (*readPid)(audit_token_t) = audit_token_to_pid;
    int (*readVersion)(audit_token_t) = audit_token_to_pidversion;
    audit_token_t token = {{0}};
    mach_msg_type_number_t count = TASK_AUDIT_TOKEN_COUNT;
    kern_return_t result = task_info(mach_task_self(), TASK_AUDIT_TOKEN,
                                    (task_info_t)&token, &count);
    if (result != KERN_SUCCESS || count != TASK_AUDIT_TOKEN_COUNT ||
        readPid(token) != getpid()) {
        fputs("Own-task audit-token check failed\n", stderr);
        return 1;
    }
    (void)readVersion(token);
    puts("Own-task audit-token ABI/accessors passed");
    return 0;
}
