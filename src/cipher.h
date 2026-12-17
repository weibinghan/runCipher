#ifndef RUNCIPHER_CIPHER_H_
#define RUNCIPHER_CIPHER_H_
#include <getopt.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/provider.h>
#include <openssl/rand.h>
#include <pwd.h>
#include <sys/wait.h>
#include <termio.h>

#define RC_CIPHER_NAME_MAX 256
#define RC_ORIGINAL_KEY_MAX 256
#define RC_INTERPRETER_MAX 64
#define RC_MAX_AAD_LENGTH 512
#define RC_MAX_SALF_LENGTH 32
#define RC_MAX_BUFFER_SIZE 2048
#define DEF_PROV "default"
#define DEF_PROV_PROP "provider = default"

#define FIPS_PROV "fips"
#define FIPS_PROV_PROP "provider=fips"

#define LEGACY_PROV "legacy"
#define LEGACY_PROV_PROP "provider=legacy"

#define PROV DEF_PROV
#define PROP DEF_PROV_PROP

#define ANYONE "Anyone"
#define NONE "None"

typedef struct runcipher *cipher_ptr;

cipher_ptr cipher_new(int argc, char *argv[]);
void cipher_free(cipher_ptr *pptr);

/*****************mode list-ciphers  begin ******************************/
void list_support_ciphers(cipher_ptr ptr);
/*****************mode list-ciphers  end ******************************/

/*****************mode encrypt  begin ******************************/

void encrypt(cipher_ptr ptr);
/*****************mode --encrypt  end ******************************/

/***************** mode decrypt begin ****************************/
void decrypt(cipher_ptr ptr);
/***************** mode decrypt end ****************************/

/***************** mode change password begin *********************/
void change_password(cipher_ptr ptr);
/***************** mode change password end ***********************/

/***************** mode run begin *********************/

void run(cipher_ptr ptr);
/***************** mode run end ***********************/

/* tool function */
int is_list_ciphers(cipher_ptr ptr);
int is_encrypt(cipher_ptr ptr);
int is_decrypt(cipher_ptr ptr);
int is_change_password(cipher_ptr ptr);
int is_run(cipher_ptr ptr);
int is_help(cipher_ptr ptr);
int is_in_file(cipher_ptr ptr);
int is_in_dir(cipher_ptr ptr);
int is_out_file(cipher_ptr ptr);
int is_out_dir(cipher_ptr ptr);

#endif
