#include <stdio.h>
int add(int a, int b) { return a + b; }
int main(void) {
    int x = 2, y = 40;
    int z = add(x, y);
    printf("z=%d\n", z);
    fprintf(stderr, "warn from stderr\n");
    return 0;
}
