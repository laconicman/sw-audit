/* Plain-file driver for the fuzz replay build: the corpus and crash
 * inputs of a [[fuzz]] target are files, so each is replayed as its
 * own process - '<binary> <file>' - the way a stored input is meant
 * to be re-run. Exit 2 means the driver itself failed (bad argument
 * count, unreadable file); it is distinct from any result the harness
 * or the code under test produced. The harness's return value is not
 * a result either: the interface reserves it for the fuzzer (0, or
 * -1 to reject an input), so the driver ignores it. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int main(int argc, char **argv)
{
    FILE    *fh;
    uint8_t *buf;
    long     size;

    if (argc != 2) {
        fprintf(stderr, "usage: %s <file>\n", argv[0]);
        return 2;
    }
    fh = fopen(argv[1], "rb");
    if (fh == NULL) {
        fprintf(stderr, "%s: cannot open %s\n", argv[0], argv[1]);
        return 2;
    }
    if (fseek(fh, 0, SEEK_END) != 0 || (size = ftell(fh)) < 0
        || fseek(fh, 0, SEEK_SET) != 0) {
        fclose(fh);
        fprintf(stderr, "%s: cannot size %s\n", argv[0], argv[1]);
        return 2;
    }
    /* a zero-length input is valid: LLVMFuzzerTestOneInput gets a
     * non-NULL pointer and size 0 */
    buf = malloc(size == 0 ? 1 : (size_t)size);
    if (buf == NULL) {
        fclose(fh);
        return 2;
    }
    if (size != 0 && fread(buf, 1, (size_t)size, fh) != (size_t)size) {
        fclose(fh);
        free(buf);
        fprintf(stderr, "%s: cannot read %s\n", argv[0], argv[1]);
        return 2;
    }
    fclose(fh);
    (void)LLVMFuzzerTestOneInput(buf, (size_t)size);
    free(buf);
    return 0;
}
