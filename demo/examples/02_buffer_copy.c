/* CWE-121/122: sao chep vao bo dem. copy_bad: that (khong kiem tra do dai). copy_ok: sai (da kiem tra do dai). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void copy_bad(const char *src) {
    char dst[32];
    strcpy(dst, src);
    printf("%s\n", dst);
}

void copy_ok(const char *src) {
    char dst[32];
    if (strlen(src) >= sizeof(dst)) return;
    strcpy(dst, src);
    printf("%s\n", dst);
}

void heap_bad(const char *src) {
    char *p = (char *)malloc(10);
    if (!p) return;
    strcpy(p, src);
    printf("%s\n", p);
    free(p);
}

int main(int argc, char **argv) {
    if (argc > 1) { copy_bad(argv[1]); copy_ok(argv[1]); heap_bad(argv[1]); }
    return 0;
}
