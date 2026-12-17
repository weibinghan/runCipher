#include "errors.h"

errors_ptr g_err = NULL;

struct errors
{
    FILE *error_stream;
    char *bufloc;
    size_t sizeloc;
};

errors_ptr errors_new()
{
    errors_ptr err = malloc(sizeof(struct errors));
    if (err == NULL)
    {
        fprintf(stderr, "int errors_new Error: Out of memory. Unable to allocate memory\n");
        return err;
    }
    err->bufloc = NULL;
    err->sizeloc = 0;
    if ((err->error_stream = open_memstream(&err->bufloc, &err->sizeloc)) == NULL)
    {
        fprintf(stderr, "int errors_new open_memstream Error(%d):%s\n", errno, strerror(errno));
        free(err);
    }

    return err;
}

void errors_free(errors_ptr *perr)
{
    if (perr == NULL || *perr == NULL)
        return;

    errors_ptr err = *perr;

    if (err->error_stream != NULL)
        fclose(err->error_stream);

    if (err->bufloc != NULL)
        free(err->bufloc);

    free(err);
    *perr = NULL;
}

void errors_printf(errors_ptr err, const char *format, ...)
{
    va_list args;
    va_start(args, format);
    vfprintf(err->error_stream, format, args);
    va_end(args);
}

const char *errors_string(errors_ptr err)
{
    if (err == NULL || err->error_stream == NULL)
        return NULL;

    fflush(err->error_stream);

    if (err->sizeloc == 0)
        return NULL;

    return err->bufloc;
}
