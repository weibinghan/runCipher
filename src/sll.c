#include "sll.h"
struct node
{
    void *data;
    struct node *next;
};

struct sll
{
    struct node *head;
    struct node *tail;
    void (*data_free_fn)(void *);
    void *(*data_alloc_fn)();
    struct node *iter;
    size_t size;
};

sll_ptr sll_new(void *(*dalloc)(), void (*dfree)(void *))
{
    sll_ptr sll = (sll_ptr)safe_malloc(sizeof(struct sll));
    if (sll != NULL)
    {
        sll->data_alloc_fn = dalloc;
        sll->data_free_fn = dfree;
    }
    return sll;
}

void *sll_add_node(sll_ptr sll)
{
    enum runcipher_code c = RC_OK;
    struct node *node = NULL;
    if ((node = safe_malloc(sizeof(struct node))) == NULL)
    {
        c = RC_ERR_NO_MEM;
        goto SLL_PUSH_END;
    }
    node->data = sll->data_alloc_fn();
    if (node->data == NULL)
    {
        c = RC_ERR_INVALID;
        goto SLL_PUSH_END;
    }
    if (sll->head == NULL)
    {
        sll->head = node;
        sll->tail = node;
        sll->size = 1;
    }
    else
    {
        sll->tail->next = node;
        sll->tail = node;
        sll->size += 1;
    }

SLL_PUSH_END:
    if (c != RC_OK)
    {
        if (node != NULL)
        {
            if (node->data != NULL)
                sll->data_free_fn(node->data);
            free(node);
        }
        return NULL;
    }
    return node->data;
}

void *sll_pop_front(sll_ptr sll)
{
    if (sll == NULL || sll->head == NULL)
        return NULL;
    struct node *h = sll->head;
    sll->head = h->next;
    void *data = h->data;
    free(h);
    return data;
}

void sll_free(sll_ptr *psll)
{
    if (psll == NULL || *psll == NULL)
        return;
    sll_ptr sll = *psll;
    struct node *curr = sll->head;
    struct node *next = NULL;
    while (curr != NULL)
    {
        next = curr->next;
        sll->data_free_fn(curr->data);
        free(curr);
        curr = next;
    }
    free(sll);
    sll = NULL;
}
void sll_iter_reset(sll_ptr sll)
{
    sll->iter = sll->head;
}

void *sll_iter_next(sll_ptr sll)
{
    if (sll->iter == NULL)
        return NULL;
    struct node *curr = sll->iter;
    sll->iter = curr->next;
    return curr->data;
}

size_t sll_size(sll_ptr sll)
{
    return sll->size;
}

#if 0
static void *test_alloc()
{
    return safe_malloc(64);
}

static void test_free(void *d)
{
    if (d == NULL)
        return;
    char *str = (char *)d;
    fprintf(stdout, "free %s\n", str);
    free(d);
}

void debug_ssl()
{
    sll_ptr sll = sll_new(test_alloc, test_free);
    void *data = sll_add_node(sll);
    strcat(data, "weibinghan  1");
    data = sll_add_node(sll);
    strcat(data, "weibinghan  2");
    data = sll_add_node(sll);
    strcat(data, "weibinghan  3");
    data = sll_add_node(sll);
    strcat(data, "weibinghan  4");
    data = sll_add_node(sll);
    strcat(data, "weibinghan  5");

    sll_iter_reset(sll);
    while ((data = sll_iter_next(sll)) != NULL)
    {
        fprintf(stdout, "iter data 1: %s\n", (char *)data);
    }

    sll_iter_reset(sll);
    while ((data = sll_iter_next(sll)) != NULL)
    {
        fprintf(stdout, "iter data 2: %s\n", (char *)data);
    }

    sll_iter_reset(sll);
    while ((data = sll_iter_next(sll)) != NULL)
    {
        fprintf(stdout, "iter data 3: %s\n", (char *)data);
    }

    sll_free(&sll);
}
#endif