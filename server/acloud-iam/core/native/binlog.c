/* Keep Connector/C structs on the C side. No policy data is read from rows. */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <mysql.h>
#include <mariadb_rpl.h>

struct policy_binlog {
    MARIADB_RPL *rpl;
    uint64_t table_id;
    int mapped;
    int pending;
};

struct policy_binlog *policy_binlog_open(MYSQL *mysql, const char *file,
                                        size_t len, unsigned long pos,
                                        unsigned int server_id) {
    struct policy_binlog *s = calloc(1, sizeof(*s));
    if (!s) return NULL;
    s->rpl = mariadb_rpl_init(mysql);
    if (s->rpl &&
        !mariadb_rpl_optionsv(s->rpl, MARIADB_RPL_FILENAME, file, len) &&
        !mariadb_rpl_optionsv(s->rpl, MARIADB_RPL_START, pos) &&
        !mariadb_rpl_optionsv(s->rpl, MARIADB_RPL_SERVER_ID, server_id) &&
        !mariadb_rpl_optionsv(s->rpl, MARIADB_RPL_VERIFY_CHECKSUM, (uint32_t)1) &&
        !mariadb_rpl_open(s->rpl)) return s;
    if (s->rpl) mariadb_rpl_close(s->rpl);
    free(s);
    return NULL;
}

void policy_binlog_close(struct policy_binlog *s) {
    mariadb_rpl_close(s->rpl);
    free(s);
}

const char *policy_binlog_error(struct policy_binlog *s) {
    return mariadb_rpl_error(s->rpl);
}

/* 1 is a policy transaction commit; 0 is irrelevant traffic; negatives
 * invalidate this subscription, so reconnect re-reads the authoritative head. */
int policy_binlog_next(struct policy_binlog *s, const char *database,
                       size_t database_len) {
    MARIADB_RPL_EVENT *e = mariadb_rpl_fetch(s->rpl, NULL);
    if (!e) return -1;
    int result = 0;
    switch ((int)e->event_type) {
    case TABLE_MAP_EVENT: {
        const struct st_mariadb_rpl_table_map_event *m = &e->event.table_map;
        static const char table[] = "policy_events";
        if (m->database.length == database_len &&
            m->table.length == sizeof(table)-1 &&
            !memcmp(m->database.str, database, database_len) &&
            !memcmp(m->table.str, table, sizeof(table)-1)) {
            s->table_id = m->table_id;
            s->mapped = 1;
        } else if (s->mapped && s->table_id == m->table_id) {
            s->mapped = 0;
        }
        break;
    }
    case WRITE_ROWS_EVENT:
    case WRITE_ROWS_EVENT_V1:
        if (s->mapped && s->table_id == e->event.rows.table_id) s->pending = 1;
        break;
    case XID_EVENT:
        result = s->pending;
        s->pending = s->mapped = 0;
        break;
    case ROTATE_EVENT:
    case QUERY_EVENT:
        /* InnoDB publications use XID; never signal on a query/rollback. */
        s->pending = s->mapped = 0;
        break;
    case 40: /* MySQL TRANSACTION_PAYLOAD_EVENT (compressed transaction). */
    case INCIDENT_EVENT:
        result = -2;
        break;
    default:
        break;
    }
    mariadb_free_rpl_event(e);
    return result;
}
