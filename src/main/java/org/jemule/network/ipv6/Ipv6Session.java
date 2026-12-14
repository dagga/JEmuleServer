/*
 * JEmuleServer - An eMule server.
 * Copyright (C) 2026 Nicolas Hernandez (hernicatgmail.com)
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

package org.jemule.network.ipv6;

import java.util.Arrays;
import java.util.function.Predicate;

/**
 * The IPv6 address one client connection announced, and what the server knows about it: whether the client reads
 * IPv6 source records, whether the address is being dialled back, and the verdict. Only an address the dial-back
 * reached is published.
 * <p>
 * The verdict is ST_IPV6_STATUS (0xAB) of OP_SERVERIDENT, a byte of bits read by aMule's ParseServerIPv6Verdict
 * (aMule master a6d6290be0, src/ServerIPv6Verdict.h): {@link #STATUS_HELD} {@code 0x01} address held,
 * {@link #STATUS_REACHABLE} {@code 0x02} reachable, {@link #STATUS_PROBED} {@code 0x04} dialled back. So {@code 0x01}
 * while the dial runs or waits for a dial to come back, {@code 0x07} when it reached the client, {@code 0x05} when it
 * did not.
 * <p>
 * The times passed in are those of a monotonic clock, in milliseconds.
 */
public final class Ipv6Session {
    public static final int STATUS_HELD = 0x01;
    public static final int STATUS_REACHABLE = 0x02;
    public static final int STATUS_PROBED = 0x04;
    /**
     * Dials in a burst, the login's address included, as ed2k-server (ipv6_probe.rs MAX_DIALS): the cap against an
     * address churn (ed2k-server#53).
     */
    public static final int MAX_DIALS = 4;
    /**
     * One dial given back every 30 minutes, up to {@link #MAX_DIALS}, as ed2k-server 0.9.91 (DIAL_REFILL_INTERVAL):
     * a long session whose prefix rotates or whose pinhole closes still gets its new address dialled (ed2k-server#67,
     * JEmuleServer#153), at most 48 more dials a day.
     */
    public static final long DIAL_REFILL_MS = 30 * 60_000L;

    /** What the server knows about the held address. */
    public enum Verdict {
        NONE,
        /** The dial runs, or is about to start. */
        PROBING,
        REACHABLE,
        UNREACHABLE,
        /** Announced while every dial was spent: dialled once one comes back ({@link #releaseHeld}). */
        WAITING
    }

    /** What a new announcement asks the server to do. */
    public enum Action {
        /** Nothing changed for the client. */
        NONE,
        /** Dial the address back ({@link #dialTarget()}). */
        DIAL,
        /** The verdict changed without a dial: tell the client. */
        REPORT
    }

    /** A dial to make: the address, and the generation its verdict must still match. */
    public record Dial(byte[] address, long generation) {}

    private byte[] loginTag;
    private byte[] address;
    private Verdict verdict = Verdict.NONE;
    private boolean readsRecords;
    /** Dials spent and not given back yet. */
    private int dials;
    /** Since when the dials spent are being given back, one per {@link #DIAL_REFILL_MS}. */
    private long refillFrom;
    /** Dials made over the whole connection. */
    private int dialsMade;
    private long generation;
    private boolean dialDue;
    /** Whether a timer waits to dial the address held at the cap ({@link #armRefillTimer}). */
    private boolean refillTimerArmed;

    /** CT_MOD_IP_V6 of OP_LOGINREQUEST, kept until the login is applied ({@link Ipv6SourceService#onLogin}). */
    public synchronized void setLoginTag(byte[] raw) {
        loginTag = raw == null ? null : raw.clone();
    }

    synchronized byte[] takeLoginTag() {
        byte[] raw = loginTag;
        loginTag = null;
        return raw;
    }

    /**
     * Applies an announced address: the login tag or OP_IPV6_UPDATE, 16 raw bytes. Rules of ed2k-server (README
     * "IPv6", ipv6_probe.rs) and aMule (docs/IPv6_Server_Sources.md):
     * <ul>
     *   <li>all zeros withdraw the address, and the records with it;</li>
     *   <li>any other address makes the client a reader of IPv6 records, but only a usable one is held;</li>
     *   <li>the address held is dialled back, the same address is dialled again only after a failure;</li>
     *   <li>at most {@link #MAX_DIALS} dials in a burst, then one every {@link #DIAL_REFILL_MS}: an address announced
     *   while every dial is spent is held ({@code 0x01}), not published, and dialled once a dial comes back.</li>
     * </ul>
     */
    synchronized Action announce(byte[] raw, Predicate<byte[]> usable, long now) {
        if (raw == null || raw.length != 16) return Action.NONE;
        if (isZero(raw)) {
            boolean changed = address != null || readsRecords;
            readsRecords = false;
            clear();
            return changed ? Action.REPORT : Action.NONE;
        }
        readsRecords = true;
        if (!usable.test(raw)) {
            boolean changed = address != null;
            clear();
            return changed ? Action.REPORT : Action.NONE;
        }
        boolean same = Arrays.equals(raw, address);
        if (same && (verdict == Verdict.PROBING || verdict == Verdict.REACHABLE)) return Action.NONE;
        refill(now);
        boolean spent = dials >= MAX_DIALS;
        // Held at the cap and repeated before a dial came back: nothing changes
        if (same && verdict == Verdict.WAITING && spent) return Action.NONE;
        address = raw.clone();
        generation++;
        dialDue = false;
        if (spent) {
            // 0x01 as ed2k-server and eNode-go: a test still to come. 0x05 would tell of a dial that never ran
            boolean changed = verdict != Verdict.WAITING;
            verdict = Verdict.WAITING;
            return changed ? Action.REPORT : Action.NONE;
        }
        verdict = Verdict.PROBING;
        dialDue = true;
        return Action.DIAL;
    }

    /**
     * The address held at the cap ({@link Verdict#WAITING}) is due for a dial once one came back: true when it is now,
     * {@link #dialTarget} then gives it.
     */
    synchronized boolean releaseHeld(long now) {
        if (verdict != Verdict.WAITING || address == null) return false;
        refill(now);
        if (dials >= MAX_DIALS) return false;
        verdict = Verdict.PROBING;
        generation++;
        dialDue = true;
        return true;
    }

    /**
     * Arms the timer of the address held at the cap, unless one is armed already.
     *
     * @return the time until a dial comes back, in milliseconds; -1 when no timer is to be armed
     */
    synchronized long armRefillTimer(long now) {
        if (verdict != Verdict.WAITING || refillTimerArmed) return -1;
        refill(now);
        refillTimerArmed = true;
        return dials < MAX_DIALS ? 0 : Math.max(0, refillFrom + DIAL_REFILL_MS - now);
    }

    /** The timer of {@link #armRefillTimer} fired. */
    synchronized void refillTimerFired() {
        refillTimerArmed = false;
    }

    /**
     * Gives back one dial per full {@link #DIAL_REFILL_MS} since {@link #refillFrom}, keeping the part of an interval
     * already run; with no dial spent, the clock starts at the next one (ed2k-server ipv6_probe.rs refill).
     */
    private void refill(long now) {
        if (dials == 0) {
            refillFrom = now;
            return;
        }
        long back = (now - refillFrom) / DIAL_REFILL_MS;
        if (back <= 0) return;
        dials = (int) Math.max(0, dials - back);
        refillFrom = dials == 0 ? now : refillFrom + back * DIAL_REFILL_MS;
    }

    private void clear() {
        address = null;
        verdict = Verdict.NONE;
        dialDue = false;
        generation++;
    }

    /** The dial due for the held address, counted against {@link #MAX_DIALS}; null if none is due. */
    synchronized Dial dialTarget(long now) {
        if (!dialDue || address == null) return null;
        dialDue = false;
        refill(now);
        dials++;
        dialsMade++;
        return new Dial(address.clone(), generation);
    }

    /**
     * Records the verdict of the dial {@code generation}.
     *
     * @return false when the client announced something else meanwhile: that verdict is stale
     */
    synchronized boolean conclude(long generation, boolean reached) {
        if (generation != this.generation || verdict != Verdict.PROBING) return false;
        verdict = reached ? Verdict.REACHABLE : Verdict.UNREACHABLE;
        return true;
    }

    /** Whether the client reads IPv6 source records: it announced an address, and did not withdraw it. */
    public synchronized boolean readsRecords() {
        return readsRecords;
    }

    /** The address the dial-back reached, null if none: the only one ever published. */
    public synchronized byte[] publishedAddress() {
        return verdict == Verdict.REACHABLE ? address.clone() : null;
    }

    public synchronized Verdict verdict() {
        return verdict;
    }

    /** Dials made over the whole connection. */
    public synchronized int dials() {
        return dialsMade;
    }

    /** Dials spent and not given back yet at {@code now}: {@link #MAX_DIALS} means none is left. */
    synchronized int dialsSpent(long now) {
        refill(now);
        return dials;
    }

    /** ST_IPV6_STATUS for the held address, 0 when none is held (the tag is then not sent). */
    public synchronized int status() {
        return switch (verdict) {
            case NONE -> 0;
            case PROBING, WAITING -> STATUS_HELD;
            case REACHABLE -> STATUS_HELD | STATUS_REACHABLE | STATUS_PROBED;
            case UNREACHABLE -> STATUS_HELD | STATUS_PROBED;
        };
    }

    private static boolean isZero(byte[] raw) {
        for (byte b : raw) if (b != 0) return false;
        return true;
    }
}
