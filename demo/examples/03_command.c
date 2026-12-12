/* CWE-78: chen lenh he dieu hanh. run_bad: that (lenh lay tu bien moi truong). run_ok: sai (lenh co dinh). */
#include <stdlib.h>
#include <stdio.h>

void run_bad(void) {
    char *cmd = getenv("USER_CMD");
    if (cmd) system(cmd);
}

void run_ok(void) {
    system("ls -l /tmp");
}

int main(void) {
    run_bad();
    run_ok();
    return 0;
}
