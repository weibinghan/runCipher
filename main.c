#include "src/cipher.h"
#include "src/util.h"
int main(int argc, char *argv[])
{
    cipher_ptr ptr = NULL;
    if ((ptr = cipher_new(argc, argv)) == NULL)
        goto MAIN_END;
    if (is_help(ptr))
    {
        usage();
    }
    else if (is_list_ciphers(ptr))
    {
        list_support_ciphers(ptr);
    }
    else if (is_encrypt(ptr))
    {
        encrypt(ptr);
    }
    else if (is_decrypt(ptr))
    {
        decrypt(ptr);
    }
    else if (is_change_password(ptr))
    {
        change_password(ptr);
    }
    else if (is_run(ptr))
    {
        run(ptr);
    }
MAIN_END:
    cipher_free(&ptr);
    return 0;
}
