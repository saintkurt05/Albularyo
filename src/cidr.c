/* cidr.c - address and network matching for allowlists. */
#include "albularyo.h"
#include "internal.h"

#include <arpa/inet.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

/* Longer than any valid entry, so nothing valid is ever cut short. */
#define ENTRY_MAX (ALB_IP_MAX + sizeof "/128")

/* ---- One network ---- */

static unsigned family_bits(bool v6)
{
    return v6 ? 128 : 32;
}

/* 010.0.0.1 is 10.0.0.1 to some systems, 8.0.0.1 to others and an error to the
 * rest, so an allowlist must not take it. */
static bool has_octal_look(const char *text)
{
    const char *colon = strrchr(text, ':'); /* ::ffff:1.2.3.4 */
    const char *octet = colon ? colon + 1 : text;

    if (!strchr(octet, '.'))
        return false;
    while (octet) {
        if (octet[0] == '0' && octet[1] >= '0' && octet[1] <= '9')
            return true;
        octet = strchr(octet, '.');
        if (octet)
            octet++;
    }
    return false;
}

/* Parse an address as a network that holds only itself. */
static bool parse_address(const char *text, alb_net *net)
{
    memset(net, 0, sizeof *net);
    net->v6 = strchr(text, ':') != NULL;
    net->bits = (unsigned char)family_bits(net->v6);
    /* Some systems accept a zone such as fe80::1%en0; it cannot match here. */
    return !strchr(text, '%') && !has_octal_look(text) &&
           inet_pton(net->v6 ? AF_INET6 : AF_INET, text, net->addr) == 1;
}

/* The parser stores ::ffff:a.b.c.d as a.b.c.d, so networks must agree. */
static void unmap_ipv4(alb_net *net)
{
    static const unsigned char mapped[12] = {[10] = 0xFF, [11] = 0xFF};

    if (!net->v6 || net->bits < 96 || memcmp(net->addr, mapped, 12) != 0)
        return;
    memmove(net->addr, net->addr + 12, 4);
    memset(net->addr + 4, 0, sizeof net->addr - 4);
    net->bits = (unsigned char)(net->bits - 96);
    net->v6 = false;
}

/* Digits only, without a leading zero: "08" could be meant as octal. */
static bool parse_bits(const char *text, unsigned max, unsigned char *bits)
{
    unsigned value = 0;

    if (text[0] == '\0' || (text[0] == '0' && text[1] != '\0'))
        return false;
    for (; *text; text++) {
        if (*text < '0' || *text > '9')
            return false;
        value = value * 10 + (unsigned)(*text - '0');
        if (value > max)
            return false;
    }
    *bits = (unsigned char)value;
    return true;
}

static void clear_host_bits(alb_net *net)
{
    for (unsigned i = 0; i < sizeof net->addr; i++) {
        if (i * 8 >= net->bits)
            net->addr[i] = 0;
        else if (net->bits - i * 8 < 8)
            net->addr[i] &= (unsigned char)(0xFFU << (8 - (net->bits - i * 8)));
    }
}

bool alb_net_parse(const char *text, alb_net *net)
{
    char address[ALB_IP_MAX];
    alb_net parsed;
    size_t len = strcspn(text, "/");

    if (len == 0 || len >= sizeof address)
        return false;
    memcpy(address, text, len);
    address[len] = '\0';
    if (!parse_address(address, &parsed))
        return false;
    if (text[len] == '/' &&
        !parse_bits(text + len + 1, family_bits(parsed.v6), &parsed.bits))
        return false;
    unmap_ipv4(&parsed);
    clear_host_bits(&parsed);
    *net = parsed;
    return true;
}

/* Is every address of `inner` also in `outer`? */
static bool covers(const alb_net *outer, const alb_net *inner)
{
    size_t bytes = outer->bits / 8U;
    unsigned rest = outer->bits % 8U;

    if (outer->v6 != inner->v6 || outer->bits > inner->bits ||
        memcmp(outer->addr, inner->addr, bytes) != 0)
        return false;
    return rest == 0 ||
           ((outer->addr[bytes] ^ inner->addr[bytes]) >> (8 - rest)) == 0;
}

static bool parse_host(const char *ip, alb_net *net)
{
    if (!parse_address(ip, net))
        return false;
    unmap_ipv4(net);
    return true;
}

bool alb_net_contains(const alb_net *net, const char *ip)
{
    alb_net address;
    return parse_host(ip, &address) && covers(net, &address);
}

/* ---- Lists: sorted, and no network inside another, for binary search ---- */

static int compare_nets(const alb_net *a, const alb_net *b)
{
    if (a->v6 != b->v6)
        return a->v6 ? 1 : -1;
    int order = memcmp(a->addr, b->addr, sizeof a->addr);
    return order != 0 ? order : (int)a->bits - (int)b->bits;
}

/* Index of the first network that sorts after `net`. */
static size_t upper_bound(const alb_netlist *list, const alb_net *net)
{
    size_t low = 0, high = list->count;
    while (low < high) {
        size_t mid = low + (high - low) / 2;
        if (compare_nets(&list->items[mid], net) <= 0)
            low = mid + 1;
        else
            high = mid;
    }
    return low;
}

/* Listed networks do not overlap, so only the one just before `at` can cover
 * a network that belongs at `at`. */
static bool covered_before(const alb_netlist *list, size_t at, const alb_net *net)
{
    return at > 0 && covers(&list->items[at - 1], net);
}

alb_status alb_netlist_add(alb_netlist *list, const alb_net *net)
{
    const alb_net added = *net; /* net may point into the list */
    size_t at = upper_bound(list, &added);
    size_t end = at;

    if (covered_before(list, at, &added))
        return ALB_OK;
    alb_net *items = alb_grow(list->items, list->count, &list->cap, sizeof *items);
    if (!items)
        return ALB_ERR_NOMEM;
    list->items = items;
    while (end < list->count && covers(&added, &items[end]))
        end++; /* now redundant */
    memmove(items + at + 1, items + end, (list->count - end) * sizeof *items);
    items[at] = added;
    list->count = list->count - (end - at) + 1;
    return ALB_OK;
}

bool alb_netlist_contains(const alb_netlist *list, const char *ip)
{
    alb_net address;
    return list->count > 0 && parse_host(ip, &address) &&
           covered_before(list, upper_bound(list, &address), &address);
}

void alb_netlist_free(alb_netlist *list)
{
    free(list->items);
    memset(list, 0, sizeof *list);
}

/* ---- Files ---- */

static bool is_blank(int c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\v' || c == '\f';
}

/*
 * Read one line without its comment and surrounding blanks into entry. Returns
 * false if it cannot be an entry: too long, or more than one word. Stops at
 * that point, so an endless line cannot hang the caller.
 */
static bool read_entry(FILE *in, char entry[ENTRY_MAX], int *last)
{
    size_t len = 0;
    bool comment = false, ended = false;
    int c;

    while ((c = getc(in)) != EOF && c != '\n') {
        if (c == '#')
            comment = true;
        if (comment)
            continue;
        if (is_blank(c)) {
            ended = len > 0;
            continue;
        }
        if (ended || c == '\0' || len + 1 >= ENTRY_MAX)
            return false;
        entry[len++] = (char)c;
    }
    entry[len] = '\0';
    *last = c;
    return true;
}

static alb_status load_entries(alb_netlist *list, FILE *in, unsigned long *line)
{
    char entry[ENTRY_MAX];
    int last = '\n';

    for (*line = 1; last != EOF; ++*line) {
        alb_net net;
        bool readable = read_entry(in, entry, &last);
        if (ferror(in))
            return ALB_ERR_IO;
        if (readable && entry[0] == '\0')
            continue;
        if (!readable || !alb_net_parse(entry, &net))
            return ALB_ERR_ARG;
        if (alb_netlist_add(list, &net) != ALB_OK)
            return ALB_ERR_NOMEM;
    }
    return ALB_OK;
}

alb_status alb_netlist_load(alb_netlist *list, const char *path,
                            unsigned long *bad_line)
{
    unsigned long line = 0;

    if (bad_line)
        *bad_line = 0;
    FILE *in = fopen(path, "rb");
    if (!in)
        return ALB_ERR_IO;
    alb_status status = load_entries(list, in, &line);
    int saved = errno;
    fclose(in);
    errno = saved;
    if (status == ALB_ERR_ARG && bad_line)
        *bad_line = line;
    return status;
}
