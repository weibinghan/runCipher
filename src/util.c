#include "util.h"
#include <dirent.h>

void *safe_malloc(size_t size)
{
    void *t = malloc(size);
    if (t == NULL)
        errors_printf(g_err,
                      "Error: Out of memory. Unable to allocate memory\n");
    else
        memset(t, 0x0, size);
    return t;
}

int check_path(const char *path, int path_type)
{
    if (access(path, F_OK | R_OK | W_OK) != 0)
    {
        if (errno == ENOENT)
        {
            errors_printf(g_err, "Error: path %s No such file or directory\n",
                          path);
            return RC_ERR_NO_ENT;
        }
        else if (errno == EACCES)
        {
            errors_printf(g_err, "Error: path %s Permission denied\n", path);
            return RC_ERR_NO_PERMS;
        }
        else
        {
            errors_printf(g_err, "Error(%d): path %s %s\n", errno, path,
                          strerror(errno));
            return RC_ERR;
        }
    }

    struct stat t = {0};
    if (stat(path, &t) == -1)
    {
        errors_printf(g_err, "Error(%d): path %s %s\n", errno, path,
                      strerror(errno));
        return RC_ERR;
    }
    if (path_type == PT_REG && !S_ISREG(t.st_mode))
    {
        errors_printf(g_err, "Error path %s not a regular file\n", path);
        return RC_ERR;
    }
    else if (path_type == PT_DIR && !S_ISDIR(t.st_mode))
    {
        errors_printf(g_err, "Error path %s not a directory\n", path);
        return RC_ERR;
    }
    return RC_OK;
}

void *safe_copy_str(char *dest, size_t *dest_size, const char *src, size_t max)
{
    *dest_size = strlen(src);
    if (*dest_size >= max)
        *dest_size = max - 1;
    return memcpy(dest, src, *dest_size);
}

void rem_dir_deli(char *path, size_t *size)
{
    size_t s = *size;
    while (s > 0 && path[s - 1] == '/')
    {
        path[s - 1] = '\0';
        --s;
    }
    *size = s;
}

#if 1
void usage(void)
{
    fprintf(stdout,
            "Usage:\n"
            "  runCipher <MODE> [OPTIONS]\n"
            "\n"
            "Description:\n"
            "  runCipher - Script Encryption and Secure Execution Tool\n"
            "\n"
            "Modes:\n"
            "  --help                 Display this help message\n"
            "  --list-ciphers         List supported encryption algorithms\n"
            "  --encrypt              Encrypt input file(s)\n"
            "  --decrypt              Decrypt an encrypted file\n"
            "  --run                  Verify and execute an encrypted file\n"
            "  --change-password      Change the encryption password\n"
            "\n"
            "Options:\n"
            "  --in-file FILE         Specify the input file\n"
            "  --in-dir DIR           Specify the input directory\n"
            "  --out-file FILE        Specify the output file\n"
            "  --out-dir DIR          Specify the output directory\n"
            "  --cipher-name NAME     Specify the encryption algorithm\n"
            "  --authorized-user USER Specify the authorized user\n"
            "                         Default: All users\n"
            "  --permissions PERMS    Specify allowed operations\n"
            "                         D: Decrypt\n"
            "                         C: Change password\n"
            "                         X: Execute\n"
            "  --encrypt-key          Specify the Encryption password \n"
            "  --decrypt-key          Specify the Encryption password \n"
            "  --interpreter           Specify "
            "allowed:bash/sh/python/python3/php/perl/ruby/node\n");
}

#else
void usage()
{
    fprintf(stdout,
            "Usage:\n"
            "  runCipher <MODE> [OPTIONS]\n"
            "\n"
            "Description:\n"
            "  runCipher - Script Encryption and Secure Execution Tool\n"
            "\n"
            "Modes:\n"
            "  --help                 Display this help message\n"
            "  --list-ciphers         List supported encryption algorithms\n"
            "  --encrypt              Encrypt input file(s)\n"
            "  --decrypt              Decrypt an encrypted file\n"
            "  --run                  Verify and execute an encrypted file\n"
            "  --change-password      Change the encryption password\n"
            "  --re-encrypt           Re-encrypt an existing encrypted file\n"
            "\n"
            "Options:\n"
            "  --in-file FILE         Specify the input file\n"
            "  --in-dir DIR           Specify the input directory\n"
            "  --out-file FILE        Specify the output file\n"
            "  --out-dir DIR          Specify the output directory\n"
            "  --cipher-name NAME     Specify the encryption algorithm\n"
            "  --authorized-user USER Specify the authorized user\n"
            "                         Default: All users\n"
            "  --permissions PERMS    Specify allowed operations\n"
            "                         D: Decrypt\n"
            "                         R: Re-encrypt\n"
            "                         C: Change password\n"
            "                         X: Execute\n"
            "\n"
            "Examples:\n"
            "  runCipher --list-ciphers\n"
            "\n"
            "  runCipher --encrypt --in-file script.sh \\\n"
            "      --out-file script.enc --cipher-name AES-256-GCM\n"
            "\n"
            "  runCipher --encrypt --in-dir ./scripts \\\n"
            "      --out-dir ./encrypted --cipher-name AES-256-GCM\n"
            "\n"
            "  runCipher --decrypt --in-file script.enc \\\n"
            "      --out-file script.sh\n"
            "\n"
            "  runCipher --run --in-file script.enc\n"
            "\n"
            "  runCipher --change-password --in-file script.enc\n"
            "\n"
            "  runCipher --re-encrypt --in-file script.enc \\\n"
            "      --out-file script-new.enc --cipher-name AES-256-GCM\n"
            "\n"
            "Permission Examples:\n"
            "  --permissions X       Execute only\n"
            "  --permissions DRX     Decrypt, re-encrypt and execute\n"
            "  --permissions DRCX    Allow all operations\n"
            "\n"
            "For more information, use: runCipher --help\n");
}
#endif
