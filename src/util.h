#ifndef RUNCIPHER_UTIL_H_
#define RUNCIPHER_UTIL_H_

#include "errors.h"

enum path_type
{
    PT_INIT,
    PT_ERR,
    PT_BLK,  // Block  块文件
    PT_CHR,  // Character 字符文件
    PT_DIR,  // Directory 目录
    PT_FIFO, // 管道
    PT_REG,  // Regular 普通文件
    PT_LNK,  // Link 符号链接
    PT_SOCK, // socket 文件
    PT_OTH,  // other
};

enum runcipher_code
{
    RC_OK = 0,
    RC_ERR = -1,
    RC_ERR_NO_MEM = -2,
    RC_ERR_NO_MODE = -3,
    RC_ERR_SYS = -4,
    RC_ERR_OPENSSL = -5,
    RC_ERR_INVALID = -6,
    RC_ERR_NOT_SUPPORT = -7,
    RC_ERR_NO_PERMS = -8,
    RC_ERR_NO_ENT = 9,
    RC_ERR_ENCRYPT_FILE = -10,
    RC_ERR_PASSWORD = -11

};

void usage();

void *safe_malloc(size_t size);
void *safe_copy_str(char *dest, size_t *dest_size, const char *src, size_t max);
void rem_dir_deli(char *path, size_t *size);

int check_path(const char *path, int path_type);

#endif
