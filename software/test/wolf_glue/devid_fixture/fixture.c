/*
 * Input of devid_sites.sh with its comments kept, as gcc -fdirectives-only gives
 * them: only the code counts. A comment naming INVALID_DEVID and wc_ecc_init(key)
 * is not a site.
 */
int in_a_function(int devId)
{
    // INVALID_DEVID in a line comment
    const char *text = "/* not the start of a comment";
    if (devId == INVALID_DEVID) { /* INVALID_DEVID, a site with a comment */
        return wc_ecc_init(0); // wc_ecc_init(
    } /* a comment that starts after code
    INVALID_DEVID
    */
    return 0;
}

static int at_column_zero(int devId)
{
devId = INVALID_DEVID;
    return '"' + INVALID_DEVID; /* INVALID_DEVID */
}

int only_in_comments(void)
{
    return 0; /* INVALID_DEVID */
}
