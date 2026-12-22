/* Exercises the MariaDB protocol extensions through MariaDB Connector/C and prints what it
 * gets back, so that two servers can be compared by their output. The statements are those
 * of tests/fixtures/captured-mariadb-11.8; the table must be empty.
 *
 * usage: capi-client <host> <port> <user> <password> [login]
 * With `login` it only authenticates (with whatever plugin the server names) and asks
 * SELECT 1.
 */
#include <mysql.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void die(const char *what, const char *why)
{
    printf("%s: FAILED %s\n", what, why);
    exit(1);
}

static MYSQL_STMT *prepare(MYSQL *m, const char *sql)
{
    MYSQL_STMT *s = mysql_stmt_init(m);
    if (!s)
        die("init", mysql_error(m));
    if (mysql_stmt_prepare(s, sql, strlen(sql)))
        die("prepare", mysql_stmt_error(s));
    return s;
}

static void bind_string(MYSQL_BIND *b, char *value)
{
    b->buffer_type = MYSQL_TYPE_STRING;
    b->buffer = value;
    b->buffer_length = strlen(value);
}

/* Prints every row of an executed statement as strings. */
static void rows(const char *what, MYSQL_STMT *s)
{
    MYSQL_RES *meta = mysql_stmt_result_metadata(s);
    if (!meta) {
        printf("%s: no result set, %llu affected\n", what, mysql_stmt_affected_rows(s));
        return;
    }
    unsigned n = mysql_num_fields(meta);
    MYSQL_FIELD *f = mysql_fetch_fields(meta);
    MYSQL_BIND b[8];
    char buf[8][64];
    unsigned long len[8];
    my_bool null[8];
    memset(b, 0, sizeof b);
    printf("%s:", what);
    for (unsigned i = 0; i < n && i < 8; i++) {
        printf(" %s", f[i].name);
        b[i].buffer_type = MYSQL_TYPE_STRING;
        b[i].buffer = buf[i];
        b[i].buffer_length = sizeof buf[i];
        b[i].length = &len[i];
        b[i].is_null = &null[i];
    }
    printf("\n");
    if (mysql_stmt_bind_result(s, b))
        die(what, mysql_stmt_error(s));
    int rc;
    while ((rc = mysql_stmt_fetch(s)) == 0) {
        printf(" ");
        for (unsigned i = 0; i < n && i < 8; i++) {
            if (null[i])
                printf(" NULL");
            else
                printf(" %.*s", (int)len[i], buf[i]);
        }
        printf("\n");
    }
    if (rc != MYSQL_NO_DATA)
        die(what, mysql_stmt_error(s));
    mysql_free_result(meta);
}

/* One bulk insert of (v, n) pairs; `n` of "" sends DEFAULT, NULL sends NULL. */
static void bulk(MYSQL *m, const char *what, unsigned count, char **v, char **n)
{
    MYSQL_STMT *s = prepare(m, "INSERT INTO rshlab.t (v, n) VALUES (?, ?)");
    MYSQL_BIND b[2];
    unsigned long vlen[8], nlen[8];
    char vind[8], nind[8];
    memset(b, 0, sizeof b);
    for (unsigned i = 0; i < count; i++) {
        vlen[i] = strlen(v[i]);
        vind[i] = STMT_INDICATOR_NONE;
        nind[i] = !n[i] ? STMT_INDICATOR_NULL : !*n[i] ? STMT_INDICATOR_DEFAULT : STMT_INDICATOR_NONE;
        nlen[i] = n[i] ? strlen(n[i]) : 0;
    }
    b[0].buffer_type = MYSQL_TYPE_STRING;
    b[0].buffer = v;
    b[0].length = vlen;
    b[0].u.indicator = vind;
    b[1].buffer_type = MYSQL_TYPE_STRING;
    b[1].buffer = n;
    b[1].length = nlen;
    b[1].u.indicator = nind;
    mysql_stmt_attr_set(s, STMT_ATTR_ARRAY_SIZE, &count);
    if (mysql_stmt_bind_param(s, b))
        die(what, mysql_stmt_error(s));
    if (mysql_stmt_execute(s))
        printf("%s: error %u %s: %s\n", what, mysql_stmt_errno(s), mysql_stmt_sqlstate(s),
               mysql_stmt_error(s));
    else
        printf("%s: %llu affected, insert id %llu, info %s\n", what, mysql_stmt_affected_rows(s),
               mysql_stmt_insert_id(s), mysql_info(m) ? mysql_info(m) : "(none)");
    mysql_stmt_close(s);
}

int main(int argc, char **argv)
{
    if (argc != 5 && argc != 6)
        die("usage", "host port user password [login]");
    MYSQL *m = mysql_init(NULL);
    my_bool no = 0;
    unsigned timeout = 10;
    mysql_options(m, MYSQL_OPT_SSL_VERIFY_SERVER_CERT, &no);
    mysql_options(m, MYSQL_OPT_CONNECT_TIMEOUT, &timeout);
    mysql_options(m, MYSQL_OPT_READ_TIMEOUT, &timeout);
    if (!mysql_real_connect(m, argv[1], argv[3], argv[4], NULL, (unsigned)atoi(argv[2]), NULL, 0))
        die("connect", mysql_error(m));
    if (argc == 6) {
        if (mysql_query(m, "SELECT 1"))
            die("query", mysql_error(m));
        MYSQL_RES *res = mysql_store_result(m);
        printf("logged in: %s\n", res ? mysql_fetch_row(res)[0] : "(none)");
        mysql_free_result(res);
        mysql_close(m);
        return 0;
    }

    char *v1[] = {"a", "b", "c"};
    char *n1[] = {"1", "2", NULL};
    bulk(m, "bulk of three", 3, v1, n1);
    char *v2[] = {"d"};
    char *n2[] = {""};
    bulk(m, "bulk with DEFAULT", 1, v2, n2);
    char *v3[] = {"e", "a", "f"};
    char *n3[] = {"1", "2", "3"};
    bulk(m, "bulk that collides", 3, v3, n3);

    /* A server-side cursor, two rows per COM_STMT_FETCH. */
    MYSQL_STMT *s = prepare(m, "SELECT id, v, n FROM rshlab.t WHERE id <= 3 ORDER BY id");
    unsigned long cursor = CURSOR_TYPE_READ_ONLY, prefetch = 2;
    mysql_stmt_attr_set(s, STMT_ATTR_CURSOR_TYPE, &cursor);
    mysql_stmt_attr_set(s, STMT_ATTR_PREFETCH_ROWS, &prefetch);
    if (mysql_stmt_execute(s))
        die("cursor", mysql_stmt_error(s));
    rows("cursor", s);
    mysql_stmt_close(s);

    /* Repeated executions: the server leaves the definitions out. */
    s = prepare(m, "SELECT id, v FROM rshlab.t WHERE id = ?");
    char *wanted[] = {"1", "2", "1", "999"};
    for (int i = 0; i < 4; i++) {
        MYSQL_BIND p;
        memset(&p, 0, sizeof p);
        bind_string(&p, wanted[i]);
        if (mysql_stmt_bind_param(s, &p) || mysql_stmt_execute(s))
            die("cached", mysql_stmt_error(s));
        rows("cached", s);
    }
    mysql_stmt_close(s);

    /* Prepare and execute in one write, the statement named -1. */
    s = mysql_stmt_init(m);
    MYSQL_BIND p;
    memset(&p, 0, sizeof p);
    bind_string(&p, "direct");
    unsigned one = 1;
    mysql_stmt_attr_set(s, STMT_ATTR_PREBIND_PARAMS, &one);
    if (mysql_stmt_bind_param(s, &p))
        die("direct", mysql_stmt_error(s));
    if (mariadb_stmt_execute_direct(s, "SELECT ?", 8))
        die("direct", mysql_stmt_error(s));
    rows("direct", s);
    mysql_stmt_close(s);

    if (mysql_query(m, "SELECT 1"))
        die("query", mysql_error(m));
    MYSQL_RES *r = mysql_store_result(m);
    printf("query: %s\n", r ? mysql_fetch_row(r)[0] : "(none)");
    mysql_free_result(r);
    mysql_close(m);
    return 0;
}
