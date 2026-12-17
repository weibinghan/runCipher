#ifndef RUNCIPHER_SINGLY_LINKED_LIST_H_
#define RUNCIPHER_SINGLY_LINKED_LIST_H_
#include "util.h"

/*
 * singly linked list
 */

typedef struct sll *sll_ptr;

sll_ptr sll_new(void *(*dalloc)(), void (*dfree)(void *));
void *sll_add_node(sll_ptr sll);
void sll_free(sll_ptr *);
size_t sll_size(sll_ptr sll);
void sll_iter_reset(sll_ptr sll);
void *sll_iter_next(sll_ptr sll);

void *sll_pop_front(sll_ptr sll);

#if 0
void debug_ssl();
#endif
#endif