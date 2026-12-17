#ifndef RUNCIPHER_ERERORS_H_
#define RUNCIPHER_ERERORS_H_
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <unistd.h>
#include <errno.h>
#include <stdarg.h>

typedef struct errors *errors_ptr;

#define errors_position_printf(err, fmt, ...) errors_printf(err, "%s:%d " fmt, __FILE__, __LINE__, ##__VA_ARGS__)

errors_ptr errors_new();
void errors_free(errors_ptr *perr);
void errors_printf(errors_ptr err, const char *format, ...);
const char *errors_string(errors_ptr err);

extern errors_ptr g_err;
#endif