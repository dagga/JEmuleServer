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

package org.jemule.core;

import org.apache.lucene.store.Directory;
import org.apache.lucene.store.Lock;
import org.apache.lucene.store.LockFactory;
import org.apache.lucene.store.NativeFSLockFactory;

import java.io.IOException;

/**
 * Lucene's lock on the index directory, which an interrupted thread cannot lose. Lucene checks its lock through a
 * {@link java.nio.channels.FileChannel} before each file it creates or deletes, and such a channel closes itself when
 * the thread using it is interrupted: the lock is then lost for good, the index cannot be committed any more, and the
 * next start rebuilds it from the database (#167). The interrupt is put aside during the check, and put back after it.
 */
final class InterruptSafeLockFactory extends LockFactory {
    static final InterruptSafeLockFactory INSTANCE = new InterruptSafeLockFactory();

    private InterruptSafeLockFactory() {}

    @Override
    public Lock obtainLock(Directory dir, String lockName) throws IOException {
        Lock lock = NativeFSLockFactory.INSTANCE.obtainLock(dir, lockName);
        return new Lock() {
            @Override
            public void ensureValid() throws IOException {
                boolean interrupted = Thread.interrupted();
                try {
                    lock.ensureValid();
                } finally {
                    if (interrupted) Thread.currentThread().interrupt();
                }
            }

            @Override
            public void close() throws IOException {
                lock.close();
            }

            @Override
            public String toString() {
                return lock.toString();
            }
        };
    }
}
