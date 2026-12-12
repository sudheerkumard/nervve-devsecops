#include <stdlib.h>
#include <string.h>
#include <alloca.h>

struct node { int v; };

void copies(char *dst, const char *src, size_t dlen) {
    // ruleid: nervve.c.copy-size-from-source
    strncpy(dst, src, strlen(src));
    // ruleid: nervve.c.copy-size-from-source
    memcpy(dst, src, strlen(src));
    // ok: nervve.c.copy-size-from-source
    strncpy(dst, src, dlen - 1);
}

void alloc(void) {
    struct node *n;
    // ruleid: nervve.c.allocation-not-checked
    n = malloc(sizeof(struct node));
    n->v = 1;

    struct node *m;
    m = malloc(sizeof(struct node));
    if (m == NULL) { return; }
    // ok: nervve.c.allocation-not-checked
    m->v = 2;
}

void stack(size_t len) {
    // ruleid: nervve.c.stack-allocation-from-variable
    char *buf = alloca(len);
    // ok: nervve.c.stack-allocation-from-variable
    char *fixed = alloca(64);
}
