package com.eternivity.auth.service;

import com.eternivity.auth.exception.AccountClosingException;
import com.eternivity.auth.security.JwtTokenProvider;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Component;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * Which accounts are waiting to be deleted. This service has no migrations, so the table is made on first
 * use. If that is impossible, sign-in goes on as before and only deleting accounts is unavailable.
 */
@Component
public class AccountDeletionStore {

    /** PENDING: closed, can be kept. ERASING: too late to keep. CANCELLED: kept, apps still to be told. */
    public enum State { PENDING, ERASING, CANCELLED }

    public record Deletion(UUID userId, State state, LocalDateTime eraseAfter, boolean appsTold) {
    }

    private static final Logger log = LoggerFactory.getLogger(AccountDeletionStore.class);
    private static final long RETRY_MILLIS = 60_000;
    private static final RowMapper<Deletion> ROW = (rs, i) -> new Deletion(
            UUID.fromString(rs.getString("user_id")), State.valueOf(rs.getString("state")),
            rs.getObject("erase_after", LocalDateTime.class), rs.getBoolean("apps_told"));

    private final JdbcTemplate jdbc;
    private final JwtTokenProvider tokenProvider;
    private volatile boolean ready;
    private long lastTry;

    public AccountDeletionStore(JdbcTemplate jdbc, JwtTokenProvider tokenProvider) {
        this.jdbc = jdbc;
        this.tokenProvider = tokenProvider;
    }

    /** Whether the table is there, making it if needed. */
    public boolean isReady() {
        return ready || prepare();
    }

    private synchronized boolean prepare() {
        long now = System.currentTimeMillis();
        if (ready || now - lastTry < RETRY_MILLIS) {
            return ready;
        }
        lastTry = now;
        try {
            if (!exists()) {
                jdbc.execute("CREATE TABLE IF NOT EXISTS account_deletions ("
                        + "user_id CHAR(36) NOT NULL PRIMARY KEY, state VARCHAR(16) NOT NULL, "
                        + "requested_at DATETIME NOT NULL, erase_after DATETIME NOT NULL, "
                        + "apps_told BOOLEAN NOT NULL DEFAULT FALSE, "
                        + "last_attempt_at DATETIME NULL, last_error VARCHAR(500) NULL)");
            }
            ready = true;
        } catch (DataAccessException e) {
            log.error("Deleting accounts is unavailable: the account_deletions table could not be made", e);
        }
        return ready;
    }

    private boolean exists() {
        return !jdbc.queryForList("SELECT 1 FROM information_schema.tables WHERE table_schema = DATABASE()"
                + " AND table_name = 'account_deletions'").isEmpty();
    }

    public Optional<Deletion> find(UUID userId) {
        return isReady()
                ? jdbc.query("SELECT * FROM account_deletions WHERE user_id = ?", ROW, userId.toString()).stream().findFirst()
                : Optional.empty();
    }

    public boolean isClosing(UUID userId) {
        return find(userId).filter(d -> d.state() != State.CANCELLED).isPresent();
    }

    /** Call before giving anyone a session, once they have proved who they are (code included). */
    public void requireOpen(UUID userId) {
        find(userId).filter(d -> d.state() != State.CANCELLED).ifPresent(d -> {
            throw new AccountClosingException(d.eraseAfter().toLocalDate(),
                    d.state() == State.PENDING ? tokenProvider.generateClosingToken(userId) : null);
        });
    }

    /** Starts the wait. An account that is already closing keeps its first date. */
    void request(UUID userId, LocalDateTime now, LocalDateTime eraseAfter) {
        jdbc.update("DELETE FROM account_deletions WHERE user_id = ? AND state = 'CANCELLED'", userId.toString());
        jdbc.update("INSERT IGNORE INTO account_deletions (user_id, state, requested_at, erase_after) VALUES (?, 'PENDING', ?, ?)",
                userId.toString(), now, eraseAfter);
    }

    /** False when there is nothing left to cancel, because erasing has begun or it was never asked for. */
    boolean cancel(UUID userId) {
        return jdbc.update("UPDATE account_deletions SET state = 'CANCELLED', apps_told = FALSE"
                + " WHERE user_id = ? AND state = 'PENDING'", userId.toString()) == 1;
    }

    /** From here the account can no longer be kept. False if it was cancelled or is not due. */
    boolean startErasing(UUID userId, LocalDateTime now) {
        return jdbc.update("UPDATE account_deletions SET state = 'ERASING', last_attempt_at = ?"
                + " WHERE user_id = ? AND (state = 'ERASING' OR (state = 'PENDING' AND erase_after <= ?))",
                now, userId.toString(), now) == 1;
    }

    List<Deletion> all() {
        return isReady() ? jdbc.query("SELECT * FROM account_deletions ORDER BY requested_at", ROW) : List.of();
    }

    void appsTold(UUID userId) {
        jdbc.update("UPDATE account_deletions SET apps_told = TRUE, last_error = NULL WHERE user_id = ?", userId.toString());
    }

    void failed(UUID userId, String error) {
        jdbc.update("UPDATE account_deletions SET last_attempt_at = ?, last_error = ? WHERE user_id = ?",
                LocalDateTime.now(), error.length() > 500 ? error.substring(0, 500) : error, userId.toString());
    }

    void remove(UUID userId) {
        jdbc.update("DELETE FROM account_deletions WHERE user_id = ?", userId.toString());
    }
}
