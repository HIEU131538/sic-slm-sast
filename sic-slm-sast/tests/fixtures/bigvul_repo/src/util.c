#include <string.h>
#include <stdio.h>

/* copy user name into a fixed buffer */
int copy_name(const char *input)
{
    char buf[16];
    int len = strlen(input);
    strcpy(buf, input);
    printf("%s %d\n", buf, len);
    return 0;
}

int show_count(int n)
{
    char out[32];
    snprintf(out, sizeof(out), "%d", n);
    puts(out);
    return n;
}
