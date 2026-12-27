package org.jemule.protocol;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

public record Tag(byte type, String name, Object value) {
    private static final Logger log = LoggerFactory.getLogger(Tag.class);
    /** Names of the ID tags (one character), shared by every tag read instead of one string each. */
    private static final String[] ID_NAMES = new String[256];

    static {
        for (int i = 0; i < ID_NAMES.length; i++) ID_NAMES[i] = String.valueOf((char) i).intern();
    }

    /** The shared name of the ID tag {@code id} (FT_*, ST_*). */
    public static String idName(int id) {
        return ID_NAMES[id & 0xFF];
    }

    // Tag types (TAGTYPE_* in eMule opcodes.h)
    public static final byte TYPE_HASH = (byte) 0x01;
    public static final byte TYPE_STRING = (byte) 0x02;
    public static final byte TYPE_INTEGER = (byte) 0x03; // TAGTYPE_UINT32
    public static final byte TYPE_FLOAT = (byte) 0x04;
    public static final byte TYPE_BOOL = (byte) 0x05;
    public static final byte TYPE_BOOLARRAY = (byte) 0x06; // <len 2 (bits)><(len/8)+1 bytes>
    public static final byte TYPE_BLOB = (byte) 0x07;
    public static final byte TYPE_INT16 = (byte) 0x08; // TAGTYPE_UINT16
    public static final byte TYPE_INT8 = (byte) 0x09; // TAGTYPE_UINT8
    public static final byte TYPE_BSOB = (byte) 0x0A; // <len 1><bytes>
    public static final byte TYPE_UINT64 = (byte) 0x0B;
    /** Compact strings (WriteNewEd2kTag): TAGTYPE_STR1..STR16, the length is encoded in the type, no length field. */
    public static final byte TYPE_STR1 = (byte) 0x11;
    public static final byte TYPE_STR16 = (byte) 0x20;

    // Server Tags (ST_ from opcodes.h)
    public static final String NAME_NAME = "\u0001"; // ST_SERVERNAME
    public static final String NAME_SERVERNAME = NAME_NAME;
    public static final String NAME_NICK = NAME_NAME; // ST_CLIENTNAME (Used in PacketTest)
    public static final String NAME_DESCRIPTION = "\u000B"; // ST_DESCRIPTION
    public static final String NAME_PING = "\u000C"; // ST_PING
    public static final String NAME_FAIL = "\r"; // ST_FAIL (Corrected to "\r" for CR character)
    public static final String NAME_PREFERENCE = "\u000E"; // ST_PREFERENCE
    public static final String NAME_PORT = "\u000F"; // ST_PORT
    public static final String NAME_IP = "\u0010"; // ST_IP
    public static final String NAME_DYNIP = "\u0085"; // ST_DYNIP
    public static final String NAME_MAXUSERS = "\u0087"; // ST_MAXUSERS
    public static final String NAME_MAX_USERS = NAME_MAXUSERS;
    public static final String NAME_MAX_FILES = "\u0089"; // ST_HARDFILES
    public static final String NAME_SOFTFILES = "\u0088"; // ST_SOFTFILES
    public static final String NAME_SOFT_FILES = NAME_SOFTFILES; // Alias for test
    public static final String NAME_HARDFILES = NAME_MAX_FILES;
    public static final String NAME_HARD_FILES = NAME_HARDFILES; // Alias for test
    public static final String NAME_LASTPING = "\u0090"; // ST_LASTPING
    public static final String NAME_VERSION = "\u0091"; // ST_VERSION (Used for ST_VERSION)
    public static final String NAME_UDPFLAGS = "\u0092"; // ST_UDPFLAGS
    public static final String NAME_AUXPORTSLIST = "\u0093"; // ST_AUXPORTSLIST
    public static final String NAME_LOWIDUSERS = "\u0094"; // ST_LOWIDUSERS
    public static final String NAME_UDPKEY = "\u0095"; // ST_UDPKEY
    public static final String NAME_UDP_KEY = NAME_UDPKEY;
    public static final String NAME_UDPKEYIP = "\u0096"; // ST_UDPKEYIP
    public static final String NAME_UDP_KEY_IP = NAME_UDPKEYIP;
    public static final String NAME_TCPPORTOBFUSCATION = "\u0097"; // ST_TCPPORTOBFUSCATION
    public static final String NAME_TCP_OBFUSCATION_PORT = NAME_TCPPORTOBFUSCATION;
    public static final String NAME_UDPPORTOBFUSCATION = "\u0098"; // ST_UDPPORTOBFUSCATION
    public static final String NAME_UDP_OBFUSCATION_PORT = NAME_UDPPORTOBFUSCATION;
    /** ST_NATT_PROOF (u32 = 1): the server takes a 0x9F proven with the session token (aMule master a6d6290be0, docs/NAT_T_Protocol.md). */
    public static final String NAME_NATT_PROOF = "\u00A9";
    /**
     * ST_NATT_IPV6 (u8 bit mask {@code NATT_IPV6_*}): the IPv6 extension of the LowID hole punch (ed2k-server#69 and #70,
     * JEmuleServer#157 and #158). In OP_SERVERIDENT next to ST_NATT_TOKEN, and in the new-format OP_SERVER_DESC_RES.
     */
    public static final String NAME_NATT_IPV6 = "\u00A7";
    /** ST_NATT_IPV6: the proof 0x9F is taken over IPv6, and 0x61 may carry the peer's IPv6 endpoint (54 bytes). */
    public static final int NATT_IPV6_KEEPALIVE = 0x01;
    /** ST_NATT_IPV6: obfuscated UDP is taken over IPv6 (TCP + 12 and TCP + 14), keyed with the sender's /64. */
    public static final int NATT_IPV6_OBFUSCATED = 0x02;
    /** ST_NATT_IPV6: the cross-server NAT callback is taken over IPv6. */
    public static final int NATT_IPV6_FOREIGN = 0x04;
    /** ST_NATT_TOKEN (hash, 16 bytes): the session's NAT callback token, new at every login, never sent over UDP. */
    public static final String NAME_NATT_TOKEN = "\u00AC";
    /** ST_IPV6_STATUS: uint8, the server's verdict on the client's IPv6 address (aMule master a6d6290be0, docs/IPv6_Server_Sources.md). */
    public static final String NAME_IPV6_STATUS = "\u00AB";

    // File Tags (FT_ from opcodes.h)
    public static final String NAME_FILENAME = "\u0001"; // FT_FILENAME (Note: same as NAME_SERVERNAME)
    public static final String NAME_FILESIZE = "\u0002"; // FT_FILESIZE
    public static final String NAME_FILESIZE_HI = "\u003A"; // FT_FILESIZE_HI
    public static final String NAME_FILETYPE = "\u0003"; // FT_FILETYPE
    public static final String NAME_FILEFORMAT = "\u0004"; // FT_FILEFORMAT
    public static final String NAME_SOURCES = "\u0015"; // FT_SOURCES
    public static final String NAME_COMPLETE_SOURCES = "\u0030"; // FT_COMPLETE_SOURCES

    // Client/Server Capability Tags (CT_ from opcodes.h)
    public static final String NAME_TCP_FLAGS = "\u0020"; // CT_SERVER_FLAGS
    public static final String NAME_CLIENT_VERSION = "\u0011"; // CT_VERSION
    public static final String NAME_EMULE_VERSION = "\u00FB"; // CT_EMULE_VERSION
    /** CT_EMULE_UDPPORTS (uint32): {@code (Kad UDP port << 16) | client UDP port}, sent by a client that may send 0x9F. */
    public static final String NAME_EMULE_UDPPORTS = "\u00F9";
    public static final String NAME_MAX_USERS_V2 = "\u0087"; // CT_MAX_USERS_V2 (Same as ST_MAXUSERS, but used in Server.java)
    public static final String NAME_SERVER_VERSION = "\u0091"; // CT_SERVER_VERSION (Same as ST_VERSION, but used in Server.java)
    /** CT_MOD_IP_V6: TAGTYPE_HASH, the client's IPv6 address as 16 raw bytes (login and hello). */
    public static final String NAME_IPV6 = "\u00AE";


    // OFFERFILES v1 (doc/offerfiles-v1.md): string-named uint32 tags, which legacy peers skip as unknown tags.
    // The client asks with NAME_OFFERFILES_VERSION in OP_LOGINREQUEST, the server answers with all three in OP_SERVERIDENT.
    public static final String NAME_OFFERFILES_VERSION = "offerfiles_v";
    public static final String NAME_OFFERFILES_BATCH_MAX = "offerfiles_batch_max";
    public static final String NAME_OFFERFILES_MIN_INTERVAL_MS = "offerfiles_min_interval_ms";
    /** Version of the OFFERFILES contract this server implements. */
    public static final int OFFERFILES_VERSION = 1;

    // Capability flags (from server.h)
    public static final int TCPFLG_COMPRESSION = 0x01;
    public static final int TCPFLG_NEWTAGS = 0x08;
    public static final int TCPFLG_UNICODE = 0x10;
    public static final int TCPFLG_TYPETAGINTEGER = 0x80;
    public static final int TCPFLG_LARGEFILES = 0x100;
    public static final int TCPFLG_UDPOBFUSCATION = 0x200;
    public static final int TCPFLG_TCPOBFUSCATION = 0x400;
    /**
     * SRV_TCPFLG_NATTRAVERSAL: Lugdunum NAT callback (aMule master a6d6290be0, docs/NAT_T_Protocol.md). Set in
     * OP_IDCHANGE only while the callback is enabled (natCallback); not part of {@link #SERVER_TCP_FLAGS}.
     */
    public static final int TCPFLG_NATT = 0x1000;
    /**
     * SRV_TCPFLG_LOWID_HOLEPUNCH: ed2k-server's LowID hole punch, TCP 0x60 / 0x61 / 0x62 (aMule master a6d6290be0,
     * docs/NAT_T_Protocol.md, "ed2k-server LowID hole punch"). Set in OP_IDCHANGE only while it is enabled
     * (natHolePunch); aMule sends 0x60 and its 0x9F keepalives only to a server that sets it.
     */
    public static final int TCPFLG_LOWID_HOLEPUNCH = 0x20000;
    /**
     * SRV_TCPFLG_HOLEPUNCH_EXTENSION: ed2k-server 0.9.85's hole-punch extension (andrey23127/ed2k-server#39): between
     * two clients that set 0x100000 with 0x1000 in CT_SERVER_FLAGS, a 0x60 wakes the target with 0x37 and the 0x61
     * carries the port of its fresh 0x9F. Set with {@link #TCPFLG_LOWID_HOLEPUNCH}.
     */
    public static final int TCPFLG_HOLEPUNCH_EXTENSION = 0x100000;
    // IPv6 source extension (SRV_TCPFLG_* in aMule master a6d6290be0, include/protocol/ed2k/Client2Server/TCP.h)
    /** SRV_TCPFLG_IPV6: the server sends IPv6 source records to the clients that read them. */
    public static final int TCPFLG_IPV6 = 0x4000;
    /** SRV_TCPFLG_IPV6_UPDATE: the server accepts OP_IPV6_UPDATE (trusted by aMule only with TCPFLG_IPV6). */
    public static final int TCPFLG_IPV6_UPDATE = 0x8000;
    /** SRV_TCPFLG_IPV6_PROBE: the server dials an IPv6 address back before publishing it. */
    public static final int TCPFLG_IPV6_PROBE = 0x400000;

    public static final int UDPFLG_EXT_GETSOURCES = 0x01;
    public static final int UDPFLG_NEWTAGS = 0x08;
    public static final int UDPFLG_UNICODE = 0x10;
    public static final int UDPFLG_LARGEFILES = 0x100;
    public static final int UDPFLG_UDPOBFUSCATION = 0x200;
    public static final int UDPFLG_TCPOBFUSCATION = 0x400;
    public static final int UDPFLG_EXT_GETSOURCES2 = 0x20; // Added for reference
    public static final int UDPFLG_EXT_GETFILES = 0x02;    // OP_GLOBSEARCHREQ2 / OP_GLOBSEARCHREQ3 supported
    /**
     * SRV_UDPFLG_FOREIGN_NAT_CALLBACK: the server takes a cross-server NAT callback, an OP_NAT_CALLBACKREQUEST (0xA6)
     * with requester ID 0 from a client logged in to another server (ed2k-server 0.9.86; aMule master a6d6290be0,
     * docs/NAT_T_Protocol.md "Wire values"). Not to be confused with SRVCAP_HOLEPUNCH_EXTENSION in CT_SERVER_FLAGS nor
     * SRV_TCPFLG_HOLEPUNCH_EXTENSION in OP_IDCHANGE, which have the same value. Set only with natCallbackCrossServer.
     */
    public static final int UDPFLG_FOREIGN_CALLBACK = 0x100000;

    /** TCP capabilities announced in OP_IDCHANGE (SRV_TCPFLG_* in eMule server.h). */
    public static final int SERVER_TCP_FLAGS = TCPFLG_COMPRESSION | TCPFLG_NEWTAGS | TCPFLG_UNICODE | TCPFLG_TYPETAGINTEGER
            | TCPFLG_LARGEFILES | TCPFLG_UDPOBFUSCATION | TCPFLG_TCPOBFUSCATION;
    /** UDP capabilities announced in ST_UDPFLAGS / OP_GLOBSERVSTATRES (SRV_UDPFLG_* in eMule server.h). */
    public static final int SERVER_UDP_FLAGS = UDPFLG_EXT_GETSOURCES | UDPFLG_EXT_GETFILES | UDPFLG_NEWTAGS | UDPFLG_UNICODE
            | UDPFLG_LARGEFILES | UDPFLG_UDPOBFUSCATION | UDPFLG_TCPOBFUSCATION;

    /** UDP capabilities announced in ST_UDPFLAGS / OP_GLOBSERVSTATRES, with the cross-server NAT callback when taken. */
    public static int serverUdpFlags(boolean foreignCallback) {
        return foreignCallback ? SERVER_UDP_FLAGS | UDPFLG_FOREIGN_CALLBACK : SERVER_UDP_FLAGS;
    }


    /** True if this tag holds an integer value (UINT8/16/32/64). */
    public boolean isInt() {
        return type == TYPE_INTEGER || type == TYPE_INT16 || type == TYPE_INT8 || type == TYPE_UINT64;
    }

    /**
     * Returns the integer value of this tag as an <b>unsigned</b> number, as eMule does
     * (all ed2k integer tags are unsigned: a UINT32 file size of 3 GiB must not become negative).
     *
     * @throws IllegalStateException if the tag is not an integer tag
     */
    public long unsignedValue() {
        return switch (value) {
            case Byte b -> Byte.toUnsignedLong(b);
            case Short sh -> Short.toUnsignedLong(sh);
            case Integer i -> Integer.toUnsignedLong(i);
            case Long l -> l;
            case null, default -> throw new IllegalStateException("Tag " + name + " is not an integer tag (type 0x"
                    + String.format("%02X", type) + ")");
        };
    }

    public void write(ByteBuffer buf) {
        if (log.isDebugEnabled()) {
            log.debug("Tag.write: name='{}', type=0x{}, value='{}', buf.position={}, buf.remaining={}",
                    name, String.format("%02X", type & 0xFF), value, buf.position(), buf.remaining());
        }

        boolean isId = name.length() == 1;
        if (isId) {
            buf.put((byte) (type | 0x80));
            buf.put((byte) name.charAt(0));
        } else {
            buf.put(type);
            byte[] nameBytes = name.getBytes(StandardCharsets.UTF_8);
            buf.putShort((short) nameBytes.length);
            buf.put(nameBytes);
        }
        writeValue(buf);
    }

    /**
     * Writes this tag in the Kademlia wire format: the name is always length-prefixed with a uint16,
     * even when it is one byte long (no compact ID form).
     */
    public void writeKad(ByteBuffer buf) {
        buf.put(type);
        byte[] nameBytes = name.getBytes(StandardCharsets.UTF_8);
        buf.putShort((short) nameBytes.length);
        buf.put(nameBytes);
        writeValue(buf);
    }

    private void writeValue(ByteBuffer buf) {
        switch (type) {
            case TYPE_STRING -> {
                byte[] valBytes = ((String) value).getBytes(StandardCharsets.UTF_8);
                buf.putShort((short) valBytes.length);
                buf.put(valBytes);
            }
            case TYPE_INTEGER -> buf.putInt(((Number) value).intValue());
            case TYPE_FLOAT -> buf.putFloat(((Number) value).floatValue());
            case TYPE_BOOL -> buf.put((byte) (((Boolean) value) ? 1 : 0));
            case TYPE_BOOLARRAY -> {
                byte[] bits = (byte[]) value;
                buf.putShort((short) (bits.length * 8));
                buf.put(bits);
                buf.put((byte) 0); // eMule reads (len/8)+1 bytes
            }
            case TYPE_BSOB -> {
                byte[] bsob = (byte[]) value;
                buf.put((byte) bsob.length);
                buf.put(bsob);
            }
            case TYPE_BLOB -> {
                byte[] blob = (byte[]) value;
                buf.putInt(blob.length);
                buf.put(blob);
            }
            case TYPE_HASH -> {
                byte[] hash = (byte[]) value;
                buf.put(hash);
            }
            case TYPE_INT16 -> buf.putShort(((Number) value).shortValue());
            case TYPE_INT8 -> buf.put(((Number) value).byteValue());
            case TYPE_UINT64 -> buf.putLong(((Number) value).longValue());
            default -> throw new IllegalArgumentException("Unknown tag type: 0x" + String.format("%02X", type));
        }
    }

    public static Tag read(ByteBuffer buf) {
        if (log.isDebugEnabled()) {
            log.debug("Tag.read: Entering, buf.position={}, buf.remaining={}", buf.position(), buf.remaining());
        }

        if (buf.remaining() < 1) {
            throw new IllegalArgumentException("Cannot read tag: buffer empty");
        }

        byte rawType = buf.get();
        boolean isId = (rawType & 0x80) != 0;
        byte type = (byte) (rawType & 0x7F);

        String name;
        if (isId) {
            if (buf.remaining() < 1) {
                throw new IllegalArgumentException("Cannot read tag name: buffer underflow (expected 1 byte for ID)");
            }
            name = idName(buf.get());
        } else {
            if (buf.remaining() < 2) {
                throw new IllegalArgumentException("Cannot read tag name length: buffer underflow");
            }
            int nameLen = Short.toUnsignedInt(buf.getShort());
            if (log.isDebugEnabled()) {
                log.debug("Tag.read: Reading name, nameLen={}, buf.position={}, buf.remaining={}", nameLen, buf.position(), buf.remaining());
            }
            if (nameLen < 0 || nameLen > buf.remaining()) {
                throw new IllegalArgumentException("Invalid tag name length: " + nameLen + " (remaining: " + buf.remaining() + ")");
            }
            if (nameLen == 1) {
                // Old tag format with a 1-byte numeric name (e.g. CTag::WriteTagToFile): same as an ID tag
                name = idName(buf.get());
            } else {
                byte[] nameBytes = new byte[nameLen];
                buf.get(nameBytes);
                name = new String(nameBytes, StandardCharsets.UTF_8);
            }
        }

        Object value;
        if (log.isDebugEnabled()) {
            log.debug("Tag.read: Name='{}', Type=0x{}, buf.position={}, buf.remaining={}", name, String.format("%02X", type & 0xFF), buf.position(), buf.remaining());
        }

        try {
            switch (type) {
                case TYPE_STRING -> {
                    if (buf.remaining() < 2) throw new IllegalArgumentException("Buffer underflow reading string length for tag " + name);
                    int valLen = Short.toUnsignedInt(buf.getShort());
                    if (log.isDebugEnabled()) {
                        log.debug("Tag.read: Reading string value, valLen={}, buf.position={}, buf.remaining={}", valLen, buf.position(), buf.remaining());
                    }
                    if (valLen < 0 || valLen > buf.remaining()) {
                        throw new IllegalArgumentException("Invalid tag string length: " + valLen + " (remaining: " + buf.remaining() + ") for tag " + name);
                    }
                    byte[] valBytes = new byte[valLen];
                    buf.get(valBytes);
                    value = new String(valBytes, StandardCharsets.UTF_8);
                }
                case TYPE_INTEGER -> {
                    if (buf.remaining() < 4) throw new IllegalArgumentException("Buffer underflow reading integer for tag " + name);
                    value = buf.getInt();
                }
                case TYPE_FLOAT -> {
                    if (buf.remaining() < 4) throw new IllegalArgumentException("Buffer underflow reading float for tag " + name);
                    value = buf.getFloat();
                }
                case TYPE_BOOL -> {
                    if (buf.remaining() < 1) throw new IllegalArgumentException("Buffer underflow reading boolean for tag " + name);
                    value = buf.get() != 0;
                }
                case TYPE_BOOLARRAY -> {
                    if (buf.remaining() < 2) throw new IllegalArgumentException("Buffer underflow reading bool array length for tag " + name);
                    int bitCount = Short.toUnsignedInt(buf.getShort());
                    int byteCount = bitCount / 8 + 1; // same formula as eMule's CTag
                    if (byteCount > buf.remaining()) throw new IllegalArgumentException("Invalid bool array length for tag " + name);
                    byte[] bits = new byte[byteCount];
                    buf.get(bits);
                    value = bits;
                }
                case TYPE_BSOB -> {
                    if (buf.remaining() < 1) throw new IllegalArgumentException("Buffer underflow reading bsob length for tag " + name);
                    int bsobLen = Byte.toUnsignedInt(buf.get());
                    if (bsobLen > buf.remaining()) throw new IllegalArgumentException("Invalid bsob length for tag " + name);
                    byte[] bsob = new byte[bsobLen];
                    buf.get(bsob);
                    value = bsob;
                }
                case TYPE_BLOB -> {
                    if (buf.remaining() < 4) throw new IllegalArgumentException("Buffer underflow reading blob length for tag " + name);
                    int blobLen = buf.getInt();
                    if (log.isDebugEnabled()) {
                        log.debug("Tag.read: Reading blob value, blobLen={}, buf.position={}, buf.remaining={}", blobLen, buf.position(), buf.remaining());
                    }
                    if (blobLen < 0 || blobLen > buf.remaining()) {
                        throw new IllegalArgumentException("Invalid tag blob length: " + blobLen + " (remaining: " + buf.remaining() + ") for tag " + name);
                    }
                    byte[] blob = new byte[blobLen];
                    buf.get(blob);
                    value = blob;
                }
                case TYPE_HASH -> {
                    if (buf.remaining() < 16) throw new IllegalArgumentException("Buffer underflow reading hash for tag " + name);
                    byte[] hash = new byte[16];
                    buf.get(hash);
                    value = hash;
                }
                case TYPE_INT16 -> {
                    if (buf.remaining() < 2) throw new IllegalArgumentException("Buffer underflow reading int16 for tag " + name);
                    value = buf.getShort();
                }
                case TYPE_INT8 -> {
                    if (buf.remaining() < 1) throw new IllegalArgumentException("Buffer underflow reading int8 for tag " + name);
                    value = buf.get();
                }
                case TYPE_UINT64 -> {
                    if (buf.remaining() < 8) throw new IllegalArgumentException("Buffer underflow reading uint64 for tag " + name);
                    value = buf.getLong();
                }
                default -> {
                    if (type >= TYPE_STR1 && type <= TYPE_STR16) {
                        // Compact string: length = type - STR1 + 1; normalized to TYPE_STRING like eMule does
                        int valLen = type - TYPE_STR1 + 1;
                        if (valLen > buf.remaining()) {
                            throw new IllegalArgumentException("Buffer underflow reading compact string for tag " + name);
                        }
                        byte[] valBytes = new byte[valLen];
                        buf.get(valBytes);
                        return new Tag(TYPE_STRING, name, new String(valBytes, StandardCharsets.UTF_8));
                    }
                    throw new IllegalArgumentException("Unknown tag type: 0x" + String.format("%02X", type) + " for tag " + name);
                }
            }
        } catch (java.nio.BufferUnderflowException e) {
            throw new IllegalArgumentException("Unexpected buffer underflow for tag " + name + " (type 0x" + String.format("%02X", type) + ")", e);
        }
        if (log.isDebugEnabled()) {
            log.debug("Tag.read: Exiting, Tag='{}', Value='{}', buf.position={}, buf.remaining={}", name, value, buf.position(), buf.remaining());
        }
        return new Tag(type, name, value);
    }

    public static List<Tag> readList(ByteBuffer buf) {
        if (log.isDebugEnabled()) {
            log.debug("Tag.readList: Entering, buf.position={}, buf.remaining={}", buf.position(), buf.remaining());
        }
        if (buf.remaining() < 4) {
            log.warn("Tag.readList: Buffer too small for count (remaining: {})", buf.remaining());
            return new ArrayList<>();
        }
        int count = buf.getInt();
        if (log.isDebugEnabled()) {
            log.debug("Tag.readList: Reading {} tags, buf.position={}, buf.remaining={}", count, buf.position(), buf.remaining());
        }
        if (count < 0 || count > 50000) { // Increased safety limit, eMule packets can be large but not infinite
             log.warn("Tag.readList: Invalid tag count: {}. Buffer position: {}, remaining: {}", count, buf.position(), buf.remaining());
             return new ArrayList<>();
        }
        
        // Final sanity check: if count * minimal_tag_size > remaining, it's definitely invalid
        // Minimal tag is 1 (type/id) + 1 (id byte) + value (could be 0 for empty string, but usually at least 1)
        if (count > 0 && count > buf.remaining()) {
            log.warn("Tag.readList: Tag count {} exceeds remaining buffer bytes {}", count, buf.remaining());
            return new ArrayList<>();
        }

        List<Tag> tags = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            try {
                tags.add(read(buf));
            } catch (Exception e) {
                log.warn("Tag.readList: Error reading tag {} of {}: {}. Stopping list read.", i, count, e.getMessage());
                break;
            }
        }
        if (log.isDebugEnabled()) {
            log.debug("Tag.readList: Exiting, read {} tags, buf.position={}, buf.remaining={}", tags.size(), buf.position(), buf.remaining());
        }
        return tags;
    }

    public static void writeList(ByteBuffer buf, List<Tag> tags) {
        buf.putInt(tags.size());
        for (Tag tag : tags) {
            tag.write(buf);
        }
    }
}