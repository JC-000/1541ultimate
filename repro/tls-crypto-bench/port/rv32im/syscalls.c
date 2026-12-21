/* Minimal picolibc system calls: only malloc (via sbrk) is used. */
#include <errno.h>
#include <sys/stat.h>
#include <stddef.h>

extern char _heap_start, _heap_end;
static char *brk_ptr;

void *sbrk(ptrdiff_t inc)
{
    char *prev;
    if (!brk_ptr) brk_ptr = &_heap_start;
    if (brk_ptr + inc > &_heap_end) { errno = ENOMEM; return (void *)-1; }
    prev = brk_ptr;
    brk_ptr += inc;
    return prev;
}
int _close(int fd) { (void)fd; return -1; }
int _fstat(int fd, struct stat *st) { (void)fd; st->st_mode = S_IFCHR; return 0; }
int _isatty(int fd) { (void)fd; return 1; }
int _lseek(int fd, int off, int wh) { (void)fd; (void)off; (void)wh; return 0; }
int _read(int fd, char *b, int n) { (void)fd; (void)b; (void)n; return 0; }
int _write(int fd, const char *b, int n) { (void)fd; (void)b; return n; }
int _getpid(void) { return 1; }
int _kill(int p, int s) { (void)p; (void)s; errno = EINVAL; return -1; }
void _exit(int code) { extern void bench_exit(int); bench_exit(code); for (;;) {} }
