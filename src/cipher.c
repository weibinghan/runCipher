#include "cipher.h"
#define _GNU_SOURCE
#include "errors.h"
#include "util.h"
#include <dirent.h>
#include <errno.h>
#include <pwd.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <termio.h>
#include <unistd.h>

typedef struct d_stream *d_stream_ptr;
enum CLI
{
    CLI_HELP = 0x100,
    CLI_IN_FILE,
    CLI_IN_DIR,
    CLI_OUT_FILE,
    CLI_OUT_DIR,
    CLI_CIPHER_NAME,
    CLI_LIST_CIPHERS,
    CLI_RUN,
    CLI_DECRYPT,
    CLI_CHANGE_PASSWORD,
    CLI_ENCRYPT,
    CLI_AUTHORIZED_USER,
    CLI_PERMISSIONS,
    CLI_ENCRYPT_KEY,
    CLI_DECRYPT_KEY,
    CLI_RUNTIME
};

enum operation_mode
{
    OP_UNDEFINED = 0,
    OP_LIST_CIPHERS,
    OP_ENCRYPT,
    OP_DECRYPT,
    OP_CHANGE_PASSWORD,
    OP_RE_ENCRYPT,
    OP_RUN,
    OP_HELP
};

struct cli_command
{
    enum operation_mode mode;
    enum path_type in_type;
    enum path_type out_type;

    size_t in_path_size;
    size_t out_path_size;
    size_t permissions_size;
    size_t authorized_user_size;
    size_t cipher_name_size;
    size_t encrypt_key_size;
    size_t decrypt_key_size;
    size_t interpreter_size;

    char in_path[PATH_MAX];
    char out_path[PATH_MAX];
    char permissions[8];
    char authorized_user[NAME_MAX];
    char cipher_name[RC_CIPHER_NAME_MAX];
    char encrypt_key[RC_ORIGINAL_KEY_MAX];
    char decrypt_key[RC_ORIGINAL_KEY_MAX];
    char interpreter[RC_INTERPRETER_MAX];
};

struct runcipher
{
    OSSL_LIB_CTX *libctx;
    OSSL_PROVIDER *prov;
    EVP_CIPHER *cipher;
    struct cli_command cli;
};

/***************************d_stream-begin****************************************/
struct d_stream
{
    BIO *io;
    FILE *f;
    char *ptr;
    size_t sizeloc;
};

static void d_stream_free(d_stream_ptr *pds)
{
    if (pds == NULL || *pds == NULL)
        return;
    if ((*pds)->io != NULL)
        BIO_free((*pds)->io);
    if ((*pds)->ptr != NULL)
        free((*pds)->ptr);
    free(*pds);
    *pds = NULL;
}
static d_stream_ptr d_stream_new(void)
{
    int err = 1;
    d_stream_ptr ds = safe_malloc(sizeof(struct d_stream));
    if (ds == NULL)
        goto DS_END;
    if ((ds->f = open_memstream(&ds->ptr, &ds->sizeloc)) == NULL)
        goto DS_END;
    if ((ds->io = BIO_new_fp(ds->f, BIO_CLOSE)) == NULL)
        goto DS_END;
    err = 0;
DS_END:
    if (err)
        d_stream_free(&ds);
    return ds;
}

static void d_stream_flush(d_stream_ptr ds)
{
    if (ds == NULL)
        return;
    (void)BIO_flush(ds->io);
    (void)fflush(ds->f);
}

/***************************d_stream-end****************************************/

/******************************** header-begin *******************************/
struct header
{
    uint8_t mark[4];
    uint8_t major;
    uint8_t minor;
    int iter;
    unsigned char iv[EVP_MAX_IV_LENGTH];
    int iv_len; // 1 byte

    unsigned char tag[EVP_MAX_AEAD_TAG_LENGTH];
    int tag_len; // 1 byte

    unsigned char salt[RC_MAX_SALF_LENGTH];
    int salt_len; // 1 byte

    char aad[RC_MAX_AAD_LENGTH];
    int aad_len; // 2 byte

    unsigned char key[EVP_MAX_KEY_LENGTH];
    int key_len;
};
static int read_pass(const char *tips, char *buf, size_t *size)
{
    struct termios term1 = {0};
    if (tcgetattr(STDIN_FILENO, &term1) != 0)
    {
        errors_printf(g_err, "tcgetattr error(%d): %s\n", errno,
                      strerror(errno));
        return RC_ERR_SYS;
    }
    struct termios term2 = term1;
    term2.c_lflag &= (tcflag_t) ~(ECHO | ICANON); /* 关回显 + 非规范 */
    term2.c_cc[VMIN] = 1;                         // 至少收到 1 个字节
    term2.c_cc[VTIME] = 0;                        // 不设超时

    if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &term2) != 0)
    {
        errors_printf(g_err, "tcsetattr1 error(%d): %s\n", errno,
                      strerror(errno));
        return RC_ERR_SYS;
    }
    size_t len = 0;
    do
    {
        fprintf(stdout, "%s: \n", tips);
        fflush(stdout);
        if (fgets(buf, RC_ORIGINAL_KEY_MAX, stdin) == NULL)
            break;

        len = strlen(buf);
        while (len > 0 && buf[len - 1] == '\n')
        {
            buf[len - 1] = '\0';
            --len;
        }

        if (len < 8)
        {
            fprintf(stderr, "\nPassword must be 8–%d characters.\n",
                    RC_ORIGINAL_KEY_MAX - 1);
            continue;
        }
        *size = len;
        break;
    } while (1);

    if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &term1) != 0)
    {
        errors_printf(g_err, "tcsetattr2 error(%d): %s\n", errno,
                      strerror(errno));
        return RC_ERR_SYS;
    }
    return RC_OK;
}
static void header_init(cipher_ptr ptr, struct header *h)
{
    h->mark[0] = 'R';
    h->mark[1] = 'C';
    h->mark[2] = 'R';
    h->mark[3] = '\r';
    h->major = '2';
    h->minor = '1';

    unsigned int rnd = 0;
    RAND_bytes((unsigned char *)&rnd, sizeof(rnd));
    h->iter = (int)(rnd % 100000) + 100000;

    h->iv_len = (uint8_t)EVP_CIPHER_get_iv_length(ptr->cipher);
    RAND_bytes(h->iv, h->iv_len);

    h->salt_len = RC_MAX_SALF_LENGTH;
    RAND_bytes(h->salt, h->salt_len);

    h->key_len = (uint8_t)EVP_CIPHER_get_key_length(ptr->cipher);

    if (ptr->cli.encrypt_key_size == 0)
    {
        read_pass("Enter encryption password (8-255 characters)",
                  ptr->cli.encrypt_key, &(ptr->cli.encrypt_key_size));
    }

    PKCS5_PBKDF2_HMAC_SHA1(ptr->cli.encrypt_key, (int)ptr->cli.encrypt_key_size,
                           h->salt, h->salt_len, h->iter, h->key_len, h->key);

    struct timespec tp = {0};
    clock_gettime(CLOCK_REALTIME, &tp);
    h->aad_len = snprintf(h->aad, sizeof(h->aad),
                          "cipher_name:%s "
                          "iter:%d "
                          "authorized-user:%s "
                          "permissions:%s "
                          "interpreter:%s "
                          "time:%ld.%ld "
                          "openssl_version:%s ",
                          EVP_CIPHER_get0_name(ptr->cipher), h->iter,
                          ptr->cli.authorized_user, ptr->cli.permissions,
                          ptr->cli.interpreter, tp.tv_sec, tp.tv_nsec,
                          OpenSSL_version(OPENSSL_VERSION_STRING));
}

static void header_write(struct header *h, BIO *io)
{
    unsigned long size = 0;
    size |= (long)h->iv_len & 0xFF;
    size |= ((long)h->tag_len << 8) & 0xFF00;
    size |= ((long)h->salt_len << 16) & 0xFF0000;
    size |= ((long)h->aad_len << 24) & 0xFFFF000000;
    BIO_write(io, h->mark, 4);
    BIO_write(io, &h->major, sizeof(h->major));
    BIO_write(io, &h->minor, sizeof(h->minor));
    BIO_write(io, &size, sizeof(size));
    BIO_write(io, h->iv, h->iv_len);
    BIO_write(io, h->tag, h->tag_len);
    BIO_write(io, h->salt, h->salt_len);
    BIO_write(io, h->aad, h->aad_len);
}
static int header_read(cipher_ptr ptr, struct header *h, BIO *io)
{
    struct cli_command *cli = &(ptr->cli);

    BIO_read(io, h->mark, 4);
    BIO_read(io, &h->major, sizeof(h->major));
    BIO_read(io, &h->minor, sizeof(h->minor));

    if (h->mark[0] != 'R' || h->mark[1] != 'C' || h->mark[2] != 'R' ||
        h->mark[3] != '\r' || h->major != '2' || h->minor != '1')
    {
        errors_printf(g_err, "parse encrypt file header fail\n");
        return RC_ERR_ENCRYPT_FILE;
    }
    unsigned long size = 0;
    BIO_read(io, &size, sizeof(size));

    h->iv_len = size & 0xFF;
    h->tag_len = (size >> 8) & 0xFF;
    h->salt_len = (size >> 16) & 0xFF;
    h->aad_len = (size >> 24) & 0xFFFF;

    BIO_read(io, h->iv, h->iv_len);
    BIO_read(io, h->tag, h->tag_len);
    BIO_read(io, h->salt, h->salt_len);
    BIO_read(io, h->aad, h->aad_len);

    if (sscanf(h->aad,
               "cipher_name:%s iter:%d authorized-user:%s permissions:%s "
               "interpreter:%s time:%*s openssl_version:%*s",
               cli->cipher_name, &h->iter, cli->authorized_user,
               cli->permissions, cli->interpreter) != 5)
    {
        errors_printf(g_err, "parse encrypt file aad data fail\n");
        return RC_ERR_INVALID;
    }
    cli->authorized_user_size = strlen(cli->authorized_user);
    cli->permissions_size = strlen(cli->permissions);
    if (strcmp(ANYONE, cli->authorized_user) != 0)
    {
        struct passwd *pwd = getpwuid(geteuid());
        if (pwd == NULL || strcmp(pwd->pw_name, cli->authorized_user) != 0)
        {
            errors_printf(g_err, "authorized user no permission\n");
            return RC_ERR_NO_PERMS;
        }
    }
    int has_x = 0, has_c = 0, has_d = 0;
    for (size_t loop = 0; loop < cli->permissions_size; ++loop)
    {
        if (cli->permissions[loop] == 'X' || cli->permissions[loop] == 'x')
            has_x = 1;
        else if (cli->permissions[loop] == 'C' || cli->permissions[loop] == 'c')
            has_c = 1;
        else if (cli->permissions[loop] == 'D' || cli->permissions[loop] == 'd')
            has_d = 1;
    }
    if ((is_decrypt(ptr) && has_d == 0) ||
        (is_change_password(ptr) && has_c == 0) || (is_run(ptr) && has_x == 0))
    {
        errors_printf(g_err, "encrypt file no permission\n");
        return RC_ERR_NO_PERMS;
    }

    if ((ptr->cipher = EVP_CIPHER_fetch(ptr->libctx, cli->cipher_name,
                                        DEF_PROV_PROP)) == NULL)
    {
        errors_printf(g_err, "parse encrypt file cipher_name: %s fail\n",
                      cli->cipher_name);
        return RC_ERR_INVALID;
    }
    h->key_len = EVP_CIPHER_get_key_length(ptr->cipher);
    return RC_OK;
}

/******************************** header-end *******************************/

/***********************************common-begin*******************************/

static int decryption(cipher_ptr ptr, BIO *in, BIO *out)
{

    EVP_CIPHER_CTX *ctx = NULL;
    struct d_stream *ds = NULL;
    struct header header = {0};
    struct cli_command *cli = &ptr->cli;
    int ok = RC_OK;
    if ((ok = header_read(ptr, &header, in)) != RC_OK)
        goto DECRYP_END;

    if (cli->decrypt_key_size == 0)
    {
        read_pass("Enter decryption password (8-255 characters)",
                  cli->decrypt_key, &(cli->decrypt_key_size));
    }
    if (PKCS5_PBKDF2_HMAC_SHA1(cli->decrypt_key, (int)cli->decrypt_key_size,
                               header.salt, header.salt_len, header.iter,
                               header.key_len, header.key) != 1)
    {
        ok = RC_ERR_OPENSSL;
        errors_position_printf(g_err, "call PKCS5_PBKDF2_HMAC_SHA1 fail\n");
        goto DECRYP_END;
    }

    if ((ctx = EVP_CIPHER_CTX_new()) == NULL)
        goto DECRYP_END;

    if (EVP_DecryptInit_ex(ctx, ptr->cipher, NULL, header.key, header.iv) != 1)
        goto DECRYP_END;

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, header.tag_len,
                            header.tag) != 1)
        goto DECRYP_END;
    int wret = 0;
    if (EVP_DecryptUpdate(ctx, NULL, &wret, (const unsigned char *)header.aad,
                          header.aad_len) != 1)
        goto DECRYP_END;

    if ((ds = d_stream_new()) == NULL)
        goto DECRYP_END;

    int rret = 0;
    unsigned char cbuf[RC_MAX_BUFFER_SIZE] = {0};
    unsigned char pbuf[RC_MAX_BUFFER_SIZE + EVP_MAX_BLOCK_LENGTH + 1] = {0};
    do
    {
        wret = 0;
        if ((rret = BIO_read(in, cbuf, sizeof(cbuf))) <= 0)
            break;
        if (EVP_DecryptUpdate(ctx, pbuf, &wret, cbuf, rret) != 1)
            goto DECRYP_END;
        if (wret <= 0)
            continue;
        BIO_write(ds->io, pbuf, wret);
    } while (1);

    if ((rret = EVP_DecryptFinal_ex(ctx, pbuf, &wret)) != 1)
    {
        errors_printf(g_err, "EVP_DecryptFinal_ex return :%d\n", rret);
        ok = RC_ERR_PASSWORD;
        goto DECRYP_END;
    }
    if (wret > 0)
        BIO_write(ds->io, pbuf, wret);

    d_stream_flush(ds);

    BIO_write(out, ds->ptr, (int)ds->sizeloc);
    ok = RC_OK;
DECRYP_END:
    if (ctx != NULL)
        EVP_CIPHER_CTX_free(ctx);
    if (ds != NULL)
        d_stream_free(&ds);
    return ok;
}

static int encryption(cipher_ptr ptr, struct header *header, BIO *in, BIO *out)
{
    EVP_CIPHER_CTX *ctx = NULL;
    d_stream_ptr ds = NULL;
    int ok = RC_OK;
    if ((ctx = EVP_CIPHER_CTX_new()) == NULL)
        goto ENCRYP_END;

    if (EVP_EncryptInit_ex(ctx, ptr->cipher, NULL, header->key, header->iv) !=
        1)
        goto ENCRYP_END;

    int wret = 0;
    if (EVP_EncryptUpdate(ctx, NULL, &wret, (const unsigned char *)header->aad,
                          header->aad_len) != 1)
        goto ENCRYP_END;

    int rret = 0;
    if ((ds = d_stream_new()) == NULL)
        goto ENCRYP_END;

    unsigned char pbuf[RC_MAX_BUFFER_SIZE] = {0};
    unsigned char cbuf[RC_MAX_BUFFER_SIZE + EVP_MAX_BLOCK_LENGTH + 1] = {0};

    do
    {
        wret = 0;
        rret = BIO_read(in, pbuf, sizeof(pbuf));
        if (rret <= 0)
            break;
        if (EVP_EncryptUpdate(ctx, cbuf, &wret, pbuf, rret) != 1)
            goto ENCRYP_END;
        if (wret <= 0)
            continue;
        BIO_write(ds->io, cbuf, wret);
    } while (1);
    if (EVP_EncryptFinal_ex(ctx, cbuf, &wret) != 1)
        goto ENCRYP_END;
    if (wret > 0)
        BIO_write(ds->io, cbuf, wret);

    d_stream_flush(ds);

    header->tag_len = EVP_CIPHER_CTX_get_tag_length(ctx);
    if (header->tag_len <= 0)
        header->tag_len = EVP_MAX_AEAD_TAG_LENGTH;

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, header->tag_len,
                            header->tag) != 1)
        goto ENCRYP_END;
    header_write(header, out);
    BIO_write(out, ds->ptr, (int)ds->sizeloc);
    ok = RC_OK;
ENCRYP_END:
    if (ctx != NULL)
        EVP_CIPHER_CTX_free(ctx);
    if (ds != NULL)
        d_stream_free(&ds);
    return ok;
}

static void traverse_handler(cipher_ptr ptr, const char *file_prefix,
                             void (*handler_file)(cipher_ptr ptr,
                                                  const char *in_file,
                                                  const char *out_file))
{
    DIR *d = NULL;
    char *tmp = NULL, *out_file = NULL, *in_file = NULL;
    struct dirent *ent = NULL;
    size_t len = 0;
    struct cli_command *cli = &(ptr->cli);
    if (cli->in_type == PT_REG)
    {
        if (cli->out_type == PT_REG)
        {
            handler_file(ptr, cli->in_path, cli->out_path);
        }
        else if (cli->out_type == PT_DIR)
        {
            tmp = strrchr(cli->in_path, '/');
            if (tmp != NULL)
                ++tmp;
            else
                tmp = cli->in_path;
            len = strlen(tmp) + cli->out_path_size + 8;
            out_file = safe_malloc(len);
            if (out_file == NULL)
                goto HANDLER_FILE;
            snprintf(out_file, len, "%s/%s", cli->out_path, tmp);
            handler_file(ptr, cli->in_path, out_file);
        }
    }
    else if (cli->in_type == PT_DIR)
    {

        if ((d = opendir(cli->in_path)) == NULL)
        {
            errors_position_printf(g_err, "opendir %s error(%d):%s\n",
                                   cli->in_path, errno, strerror(errno));
            goto HANDLER_FILE;
        }
        while ((ent = readdir(d)) != NULL)
        {
            if ((ent->d_name[0] == '.' && ent->d_name[1] == '\0') ||
                (ent->d_name[0] == '.' && ent->d_name[1] == '.' &&
                 ent->d_name[2] == '\0') ||
                ent->d_type != DT_REG)
                continue;

            len = strlen(ent->d_name) + ptr->cli.in_path_size + 8;
            in_file = safe_malloc(len);
            if (in_file == NULL)
                goto HANDLER_FILE;
            snprintf(in_file, len, "%s/%s", cli->in_path, ent->d_name);

            len = strlen(ent->d_name) + cli->out_path_size + 8;
            out_file = safe_malloc(len);
            if (out_file == NULL)
                goto HANDLER_FILE;
            snprintf(out_file, len, "%s/%s_%s", cli->out_path, file_prefix,
                     ent->d_name);
            handler_file(ptr, in_file, out_file);

            free(in_file);
            free(out_file);
            in_file = NULL;
            out_file = NULL;
        }
    }
HANDLER_FILE:
    if (d != NULL)
        closedir(d);
    if (out_file != NULL)
        free(out_file);
    if (in_file != NULL)
        free(in_file);
}

static void traverse_change(cipher_ptr ptr,
                            void (*handler)(cipher_ptr ptr,
                                            const char *in_file))
{
    DIR *d = NULL;
    char *in_file = NULL;
    struct dirent *ent = NULL;

    size_t len = 0;
    struct cli_command *cli = &(ptr->cli);
    if (cli->in_type == PT_REG)
    {
        handler(ptr, cli->in_path);
    }
    else if (cli->in_type == PT_DIR)
    {
        if ((d = opendir(cli->in_path)) == NULL)
        {
            errors_printf(g_err, "open %s fail: %s\n", cli->in_path,
                          strerror(errno));
            goto TC_END;
        }

        const char *tmp = strrchr(cli->in_path, '/');
        if (tmp != NULL)
            ++tmp;
        else
            tmp = cli->in_path;

        while ((ent = readdir(d)) != NULL)
        {
            if ((ent->d_name[0] == '.' && ent->d_name[1] == '\0') ||
                (ent->d_name[0] == '.' && ent->d_name[1] == '.' &&
                 ent->d_name[2] == '\0') ||
                ent->d_type != DT_REG)
                continue;

            len = strlen(ent->d_name) + cli->in_path_size + 8;
            if ((in_file = safe_malloc(len)) == NULL)
                goto TC_END;
            snprintf(in_file, len, "%s/%s", tmp, ent->d_name);
            handler(ptr, in_file);
            free(in_file);
            in_file = NULL;
        }
    }

TC_END:
    if (d != NULL)
        closedir(d);
    if (in_file != NULL)
        free(in_file);
}

/***********************************common-end*******************************/

/***********************************cli-parse-begin
 * *******************************/
int cli_parse(struct cli_command *cli, int argc, char *argv[])
{
    int opt = 0;
    struct option const long_options[] = {
        {"help", no_argument, NULL, CLI_HELP},
        {"list-ciphers", no_argument, NULL, CLI_LIST_CIPHERS},
        {"encrypt", no_argument, NULL, CLI_ENCRYPT},
        {"decrypt", no_argument, NULL, CLI_DECRYPT},
        {"run", no_argument, NULL, CLI_RUN},
        {"change-password", no_argument, NULL, CLI_CHANGE_PASSWORD},
        {"cipher-name", required_argument, NULL, CLI_CIPHER_NAME},
        {"in-file", required_argument, NULL, CLI_IN_FILE},
        {"in-dir", required_argument, NULL, CLI_IN_DIR},
        {"out-file", required_argument, NULL, CLI_OUT_FILE},
        {"out-dir", required_argument, NULL, CLI_OUT_DIR},
        {"authorized-user", required_argument, NULL, CLI_AUTHORIZED_USER},
        {"permissions", required_argument, NULL, CLI_PERMISSIONS},
        {"encrypt-key", required_argument, NULL, CLI_ENCRYPT_KEY},
        {"decrypt-key", required_argument, NULL, CLI_DECRYPT_KEY},
        {"interpreter", required_argument, NULL, CLI_RUNTIME},
        {NULL, 0, NULL, 0}};

    while ((opt = getopt_long(argc, argv, "", long_options, NULL)) != -1)
    {
        switch (opt)
        {
        case CLI_HELP:
            cli->mode = OP_HELP;
            break;
        case CLI_RUN:
            cli->mode = OP_RUN;
            break;
        case CLI_DECRYPT:
            cli->mode = OP_DECRYPT;
            break;
        case CLI_CHANGE_PASSWORD:
            cli->mode = OP_CHANGE_PASSWORD;
            break;
        case CLI_ENCRYPT:
            cli->mode = OP_ENCRYPT;
            break;
        case CLI_LIST_CIPHERS:
            cli->mode = OP_LIST_CIPHERS;
            break;
        case CLI_IN_FILE:
            safe_copy_str(cli->in_path, &(cli->in_path_size), optarg,
                          sizeof(cli->in_path));
            rem_dir_deli(cli->in_path, &(cli->in_path_size));
            cli->in_type = PT_REG;
            break;
        case CLI_IN_DIR:
            safe_copy_str(cli->in_path, &(cli->in_path_size), optarg,
                          sizeof(cli->in_path));
            rem_dir_deli(cli->in_path, &(cli->in_path_size));
            cli->in_type = PT_DIR;
            break;
        case CLI_OUT_FILE:
            safe_copy_str(cli->out_path, &(cli->out_path_size), optarg,
                          sizeof(cli->out_path));
            rem_dir_deli(cli->out_path, &(cli->out_path_size));
            cli->out_type = PT_REG;
            break;
        case CLI_OUT_DIR:
            safe_copy_str(cli->out_path, &(cli->out_path_size), optarg,
                          sizeof(cli->out_path));
            rem_dir_deli(cli->out_path, &(cli->out_path_size));
            cli->out_type = PT_DIR;
            break;
        case CLI_RUNTIME:
            safe_copy_str(cli->interpreter, &(cli->interpreter_size), optarg,
                          sizeof(cli->interpreter));
            break;
        case CLI_CIPHER_NAME:
            safe_copy_str(cli->cipher_name, &(cli->cipher_name_size), optarg,
                          sizeof(cli->cipher_name));
            break;
        case CLI_AUTHORIZED_USER:
            safe_copy_str(cli->authorized_user, &(cli->authorized_user_size),
                          optarg, sizeof(cli->authorized_user));
            break;
        case CLI_PERMISSIONS:
            safe_copy_str(cli->permissions, &(cli->permissions_size), optarg,
                          sizeof(cli->permissions));
            break;
        case CLI_ENCRYPT_KEY:
            safe_copy_str(cli->encrypt_key, &cli->encrypt_key_size, optarg,
                          RC_ORIGINAL_KEY_MAX);
            break;
        case CLI_DECRYPT_KEY:
            safe_copy_str(cli->decrypt_key, &cli->decrypt_key_size, optarg,
                          RC_ORIGINAL_KEY_MAX);
            break;
        }
    }
    if (cli->mode == OP_UNDEFINED)
    {
        errors_printf(
            g_err, "Error: No mode specified. Please select one mode: --help | "
                   "--list-ciphers | --encrypt | --decrypt | --run "
                   "| --change-password | --re-encrypt\n");
        return RC_ERR_INVALID;
    }
    return RC_OK;
}

/***********************************cli-parse-end
 * *******************************/

/***********************************cipher-ptr-begin
 * *******************************/

cipher_ptr cipher_new(int argc, char *argv[])
{
    if ((g_err = errors_new()) == NULL)
    {
        exit(1);
    }
    int rc = RC_OK;
    cipher_ptr ptr = NULL;
    if ((ptr = safe_malloc(sizeof(struct runcipher))) == NULL)
    {
        rc = RC_ERR_NO_MEM;
        goto CIPHER_END;
    }
    if (cli_parse(&(ptr->cli), argc, argv) != RC_OK)
    {
        rc = RC_ERR_INVALID;
        goto CIPHER_END;
    }

    if ((ptr->libctx = OSSL_LIB_CTX_new()) == NULL)
    {
        errors_position_printf(g_err, "OSSL_LIB_CTX_new return NULL\n");
        rc = RC_ERR_OPENSSL;
        goto CIPHER_END;
    }

    if ((ptr->prov = OSSL_PROVIDER_load(ptr->libctx, PROV)) == NULL)
    {
        errors_position_printf(g_err, "OSSL_PROVIDER_load return NULL\n");
        rc = RC_ERR_OPENSSL;
        goto CIPHER_END;
    }
CIPHER_END:
    if (rc != RC_OK)
    {
        cipher_free(&ptr);
        return NULL;
    }
    return ptr;
}

void cipher_free(cipher_ptr *pptr)
{
    if (pptr == NULL || *pptr == NULL)
        return;

    unsigned long err = 0;
    while ((err = ERR_get_error()) != 0)
    {
        const char *reason = ERR_reason_error_string(err);
        if (reason != NULL)
            errors_printf(g_err, "Error openssl: %s\n", reason);
    }
    cipher_ptr ptr = *pptr;
    if (ptr->prov != NULL)
        OSSL_PROVIDER_unload(ptr->prov);
    if (ptr->libctx != NULL)
        OSSL_LIB_CTX_free(ptr->libctx);
    free(ptr);
    ptr = NULL;
    const char *tmp = NULL;
    if ((tmp = errors_string(g_err)) != NULL)
    {
        fprintf(stderr, "%s", tmp);
    }
    errors_free(&g_err);
}

/***********************************cipher-ptr-end
 * *******************************/

/*****************mode list-ciphers begin ******************************/
static void get_supported_ciphers(EVP_CIPHER *mac, void *arg)
{
    (void)arg;
    const char *crypter_name = EVP_CIPHER_get0_name(mac);
    size_t name_len = strlen(crypter_name);
    if (name_len <= 4)
        return;

    // only use gcm mode  algorithms
    if (crypter_name[name_len - 1] != 'M' ||
        crypter_name[name_len - 2] != 'C' ||
        crypter_name[name_len - 3] != 'G' || crypter_name[name_len - 4] != '-')
        return;
    fprintf(stdout, "%s\n", crypter_name);
}

void list_support_ciphers(cipher_ptr ptr)
{
    if (ptr == NULL || ptr->libctx == NULL)
        return;
    EVP_CIPHER_do_all_provided(ptr->libctx, get_supported_ciphers, NULL);
}

/*****************mode list-ciphers  end ******************************/

/*****************mode encrypt begin ******************************/
static int check_encrypt(cipher_ptr ptr)
{
    struct cli_command *cli = &(ptr->cli);
    //--encrypt --in-file/--in-dir  --out-file/--out-dir  --cipher_name
    //--permissions --authorized-user
    if (cli->cipher_name_size == 0)
    {
        errors_printf(g_err, "Error: --encrypt requires --cipher-name.\n");
        return RC_ERR_INVALID;
    }

    if (cli->cipher_name_size < 5 ||
        cli->cipher_name[cli->cipher_name_size - 1] != 'M' ||
        cli->cipher_name[cli->cipher_name_size - 2] != 'C' ||
        cli->cipher_name[cli->cipher_name_size - 3] != 'G' ||
        cli->cipher_name[cli->cipher_name_size - 4] != '-')
    {
        errors_printf(
            g_err,
            "Error: Only OpenSSL xxx-GCM AEAD algorithms are supported\n");
        return RC_ERR_INVALID;
    }

    if (cli->in_type == PT_INIT || cli->out_type == PT_INIT)
    {
        errors_printf(g_err,
                      "Error: --encrypt requires --in-file/--out-file  or "
                      "--in-dir/--out-dir\n");
        return RC_ERR_INVALID;
    }

    if (cli->in_type == PT_DIR && cli->in_type != cli->out_type)
    {
        errors_printf(g_err, "Error: --encrypt --out-dir requires --out-dir\n");
        return RC_ERR_INVALID;
    }

    if (/*cli->in_type == PT_REG &&*/
        cli->in_path_size == cli->out_path_size &&
        strcmp(cli->in_path, cli->out_path) == 0)
    {

        errors_printf(g_err,
                      "Error: Input and output path must be different\n");
        return RC_ERR_INVALID;
    }

    if (check_path(cli->in_path, (int)cli->in_type) != RC_OK)
    {
        return RC_ERR_INVALID;
    }

    if (cli->out_type == PT_DIR &&
        check_path(cli->out_path, (int)cli->out_type) != RC_OK)
    {
        return RC_ERR_INVALID;
    }
    int hasX = 0;
    if (cli->permissions_size > 0)
    {
        size_t len = cli->permissions_size;
        size_t loop = 0;
        for (loop = 0; loop < len; ++loop)
        {
            if (!(cli->permissions[loop] == 'D' ||
                  cli->permissions[loop] == 'd' ||
                  cli->permissions[loop] == 'C' ||
                  cli->permissions[loop] == 'c' ||
                  cli->permissions[loop] == 'X' ||
                  cli->permissions[loop] == 'x'))
            {
                errors_printf(
                    g_err,
                    "Error: Unknown permission '%c' in --permissions. Valid "
                    "values: D, R, C, X.\n",
                    cli->permissions[loop]);
                return RC_ERR_INVALID;
            }
        }

        for (loop = 0; loop < len; ++loop)
        {
            if (cli->permissions[loop] == 'X' || cli->permissions[loop] == 'x')
            {
                hasX = 1;
                break;
            }
        }
    }
    else
    {
        errors_printf(g_err, "Error: --encrypt requires --permissions\n");
    }

    if (hasX == 1 && cli->interpreter_size == 0)
    {
        errors_printf(g_err,
                      "Error:  permission 'X' requires  --interpreter\n");
        return RC_ERR_INVALID;
    }

    if (cli->interpreter_size > 0)
    {
        if (!(strcmp("bash", cli->interpreter) == 0 ||
              strcmp("sh", cli->interpreter) == 0 ||
              strcmp("python", cli->interpreter) == 0 ||
              strcmp("python3", cli->interpreter) == 0 ||
              strcmp("php", cli->interpreter) == 0 ||
              strcmp("perl", cli->interpreter) == 0 ||
              strcmp("ruby", cli->interpreter) == 0 ||
              strcmp("node", cli->interpreter) == 0))
        {
            errors_printf(g_err, "Error: Supported interpreter %s\n",
                          cli->interpreter);
            return RC_ERR_INVALID;
        }
    }

    if (cli->encrypt_key_size > 0)
    {
        if (cli->encrypt_key_size < 8 ||
            cli->encrypt_key_size >= RC_ORIGINAL_KEY_MAX)
        {
            errors_printf(g_err, "password must be 8–%d characters.\n",
                          (RC_ORIGINAL_KEY_MAX - 1));
            return RC_ERR_INVALID;
        }
    }

    return RC_OK;
}

static void encrypt_file(cipher_ptr ptr, const char *in_file,
                         const char *out_file)
{
    BIO *in = NULL;
    BIO *out = NULL;

    struct header h = {0};
    header_init(ptr, &h);
    if ((in = BIO_new_file(in_file, "rb")) == NULL)
    {
        errors_printf(g_err, "open %s fail\n", in_file);
        goto EF_END;
    }
    if ((out = BIO_new_file(out_file, "wb")) == NULL)
    {
        errors_printf(g_err, "open %s fail\n", in_file);
        goto EF_END;
    }

    if (encryption(ptr, &h, in, out) == RC_OK)
        fprintf(stdout, "encrypt %s success\n", in_file);
    else
        fprintf(stdout, "encrypt %s fail\n", in_file);

EF_END:
    if (in != NULL)
        BIO_free(in);
    if (out != NULL)
        BIO_free(out);
}

void encrypt(cipher_ptr ptr)
{
    if (check_encrypt(ptr) != RC_OK)
        return;
    ptr->cipher =
        EVP_CIPHER_fetch(ptr->libctx, ptr->cli.cipher_name, DEF_PROV_PROP);
    if (ptr->cipher == NULL)
    {
        errors_printf(g_err, "not supports AEAD algorithms: %s\n",
                      ptr->cli.cipher_name);
        return;
    }
    struct cli_command *cli = &(ptr->cli);

    if (cli->authorized_user_size == 0)
    {
        strcat(cli->authorized_user, ANYONE);
        cli->authorized_user_size = 6;
    }
    if (cli->interpreter_size == 0)
    {
        strcat(cli->interpreter, NONE);
        cli->interpreter_size = 4;
    }

    traverse_handler(ptr, "en", encrypt_file);
}

/*****************mode encrypt end ******************************/

/*****************mode decrypt begin ******************************/
static int check_decrypt(cipher_ptr ptr)
{
    struct cli_command *cli = &(ptr->cli);
    if (cli->in_type == PT_INIT || cli->out_type == PT_INIT)
    {
        errors_printf(g_err,
                      "Error: --decrypt requires --in-file/--out-file  or "
                      "--in-dir/--out-dir.\n");
        return RC_ERR_INVALID;
    }
    if (/*cli->in_type == PT_REG &&*/
        cli->in_path_size == cli->out_path_size &&
        strcmp(cli->in_path, cli->out_path) == 0)
    {

        errors_printf(g_err,
                      "Error: Input and output path must be different\n");
        return RC_ERR_INVALID;
    }

    if (check_path(cli->in_path, (int)cli->in_type) != RC_OK)
    {
        return RC_ERR_INVALID;
    }

    if (cli->out_type == PT_DIR &&
        check_path(cli->out_path, (int)cli->out_type) != RC_OK)
    {
        return RC_ERR_INVALID;
    }
    return RC_OK;
}

static void decrypt_file(cipher_ptr ptr, const char *in_file,
                         const char *out_file)
{
    BIO *in = NULL;
    BIO *out = NULL;
    int ok = RC_OK;
    if ((in = BIO_new_file(in_file, "rb")) == NULL)
    {
        errors_printf(g_err, "open %s fail\n", in_file);
        goto DF_END;
    }
    if ((out = BIO_new_file(out_file, "wb")) == NULL)
    {
        errors_printf(g_err, "open %s fail\n", out_file);
        goto DF_END;
    }
    ok = decryption(ptr, in, out);
    if (ok == RC_OK)
    {
        fprintf(stdout, "decrypt %s success\n", in_file);
    }
    else
    {
        if (ok == RC_ERR_PASSWORD)
        {
            fprintf(stdout,
                    "Error: Failed: wrong password or encrypted file has "
                    "been tampered with\n");
        }
    }

DF_END:
    if (in != NULL)
        BIO_free(in);
    if (out != NULL)
        BIO_free(out);
    if (ok != RC_OK)
        remove(out_file);
}
void decrypt(cipher_ptr ptr)
{
    if (check_decrypt(ptr) != RC_OK)
        return;
    traverse_handler(ptr, "de", decrypt_file);
}
/*****************mode decrypt end ******************************/

/***************** mode change password begin *********************/

static int check_change_password(cipher_ptr ptr)
{
    struct cli_command *cli = &(ptr->cli);
    if (cli->in_type == PT_INIT)
    {
        errors_printf(
            g_err, "Error: --change-password requires --in-file/--out-file.\n");
        return RC_ERR_INVALID;
    }

    if (check_path(cli->in_path, (int)cli->in_type) != RC_OK)
        return RC_ERR_INVALID;
    /*
    if (cli->encrypt_key_size == 0 || cli->decrypt_key_size == 0)
    {
        errors_printf(g_err, "Error: --change-password requires  --encrypt-key "
                             "and  --decrypt-key.\n");
        return RC_ERR_INVALID;
    }
    */
    return RC_OK;
}

static void change_password_file(cipher_ptr ptr, const char *in_file)
{
    // struct cli_command *cli = &(ptr->cli);
    BIO *in = NULL;
    BIO *out = NULL;
    d_stream_ptr mstream = NULL;

    if ((in = BIO_new_file(in_file, "rb")) == NULL)
        goto CPF_END;

    if ((mstream = d_stream_new()) == NULL)
        goto CPF_END;
    int ret = 0;
    if ((ret = decryption(ptr, in, mstream->io)) != RC_OK)
    {
        if (ret == RC_ERR_PASSWORD)
        {
            fprintf(stdout,
                    "Error: Failed: wrong password or encrypted file has "
                    "been tampered with\n");
        }
        goto CPF_END;
    }

    d_stream_flush(mstream);

    BIO_free(in);
    if ((in = BIO_new_mem_buf(mstream->ptr, (int)mstream->sizeloc)) == NULL)
        goto CPF_END;
    if ((out = BIO_new_file(in_file, "wb")) == NULL)
        goto CPF_END;
    struct header h = {0};
    header_init(ptr, &h);
    if (encryption(ptr, &h, in, out) == RC_OK)
        fprintf(stdout, "%s change password success\n", in_file);
    else
        fprintf(stdout, "%s change password fail\n", in_file);

CPF_END:
    if (in != NULL)
        BIO_free(in);
    if (out != NULL)
        BIO_free(out);
    if (mstream != NULL)
        d_stream_free(&mstream);
}

void change_password(cipher_ptr ptr)
{
    if (check_change_password(ptr) != RC_OK)
        return;
    traverse_change(ptr, change_password_file);
}

/***************** mode change password end ***********************/

/***************** mode run begin *********************/
static int check_run(cipher_ptr ptr)
{
    struct cli_command *cli = &ptr->cli;

    if (cli->in_type != PT_REG)
    {
        errors_printf(g_err, "Error: --run requires --in-file\n");
        return RC_ERR_INVALID;
    }
    int ret = RC_OK;
    if ((ret = check_path(cli->in_path, (int)cli->in_type)) != RC_OK)
        return ret;

    return RC_OK;
}
void run(cipher_ptr ptr)
{
    if (check_run(ptr) != RC_OK)
        return;
    d_stream_ptr mstream = NULL;
    BIO *in = NULL;
    pid_t pid = 0;
    struct cli_command *cli = &ptr->cli;
    if ((in = BIO_new_file(cli->in_path, "rb")) == NULL)
        goto RUN_END;
    if ((mstream = d_stream_new()) == NULL)
        goto RUN_END;
    int ret = 0;
    if ((ret = decryption(ptr, in, mstream->io)) != RC_OK)
    {
        if (ret == RC_ERR_PASSWORD)
        {
            fprintf(stdout,
                    "Error: Failed: wrong password or encrypted file has "
                    "been tampered with\n");
        }
        goto RUN_END;
    }
    d_stream_flush(mstream);
    if ((pid = fork()) == 0)
    {
        const char *param = "-e";
        if (strcmp("bash", cli->interpreter) == 0 ||
            strcmp("sh", cli->interpreter) == 0 ||
            strcmp("python", cli->interpreter) == 0 ||
            strcmp("python3", cli->interpreter) == 0)
        {
            param = "-c";
        }
        else if (strcmp("php", cli->interpreter) == 0)
        {
            param = "-r";
        }
        execlp(cli->interpreter, cli->interpreter, param, mstream->ptr, NULL);
    }
    else if (pid > 0)
    {
        int childStatus = 0;
        while (waitpid(pid, &childStatus, 0) == -1 && errno == EINTR)
        {
        }

        if (WIFEXITED(childStatus))
        {
            int status = WEXITSTATUS(childStatus);
            fprintf(stdout, "run success code:%d\n", status);
        }
        else if (WIFSIGNALED(childStatus))
        {
            errors_printf(g_err, "exit by signal: %d\n", WTERMSIG(childStatus));
        }
        else if (WIFSTOPPED(childStatus))
        {
            errors_printf(g_err, "stop by signal: %d\n", WSTOPSIG(childStatus));
        }
        else
        {
            errors_printf(g_err, "exit by other\n");
        }
    }
    else
    {
        errors_printf(g_err, "fork error(%d):%s\n", errno, strerror(errno));
        goto RUN_END;
    }

RUN_END:
    if (mstream != NULL)
        d_stream_free(&mstream);
}
/***************** mode run end ***********************/

/* tool function */
int is_list_ciphers(cipher_ptr ptr) { return ptr->cli.mode == OP_LIST_CIPHERS; }
int is_encrypt(cipher_ptr ptr) { return ptr->cli.mode == OP_ENCRYPT; }
int is_decrypt(cipher_ptr ptr) { return ptr->cli.mode == OP_DECRYPT; }
int is_change_password(cipher_ptr ptr)
{
    return ptr->cli.mode == OP_CHANGE_PASSWORD;
}
int is_run(cipher_ptr ptr) { return ptr->cli.mode == OP_RUN; }
int is_help(cipher_ptr ptr) { return ptr->cli.mode == OP_HELP; }
int is_in_file(cipher_ptr ptr) { return ptr->cli.in_type == PT_REG; }
int is_in_dir(cipher_ptr ptr) { return ptr->cli.in_type == PT_DIR; }
int is_out_file(cipher_ptr ptr) { return ptr->cli.out_type == PT_REG; }
int is_out_dir(cipher_ptr ptr) { return ptr->cli.out_type == PT_REG; }
int is_no_mode(cipher_ptr ptr) { return ptr->cli.mode == OP_UNDEFINED; }
