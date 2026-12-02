# The original client's key functions, in assembly

Short excerpts from the Odigo 3.0 beta client (build 537), Intel syntax,
addresses as loaded at each DLL's base of 0x10000000. Each function here is
one the server has to interoperate with, and each maps to one part of this
project. Repetitive register saving and stack cleanup are omitted; nothing
else is changed.

## 1. CNwMessage::Encode - writing the 11-byte header

`OdigoMsg.dll`, 0x1002b5f0. Every message the client sends starts with these
five writes. `ebx` is the message object, so the offsets show where each
header field lives in the object (opcode +0x48, MessageId +0x40,
SeqInMsg +0x18, TotalSeq +0x14).

```
1002b68f  mov    cx, WORD PTR [ebx+0x48]   ; opcode field of the message
1002b6aa  call   0x10017300                ; WriteShort(opcode)
1002b6b5  push   0x43                      ; the 'C' type/version byte
1002b6b9  call   0x100172e0                ; WriteByte(0x43)
1002b6be  mov    ecx, DWORD PTR [ebx+0x40] ; MessageId
1002b6ca  call   0x10017360                ; WriteLong(MessageId)
1002b6cf  mov    ax, WORD PTR [ebx+0x18]   ; SeqInMsg
1002b6dc  call   0x10017300                ; WriteShort(SeqInMsg)
1002b6e1  mov    dx, WORD PTR [ebx+0x14]   ; TotalSeq
1002b6ee  call   0x10017300                ; WriteShort(TotalSeq)
```

That is the whole header: opcode (2 bytes), 0x43, MessageId (4), SeqInMsg
(2), TotalSeq (2). Derived classes call their parent's Encode first and then
append their own fields, so the wire layout falls out of the class chain.
The server side of this is `header.py`, and the per-message layouts in
`messages.py` mirror these Encode functions one line each.

## 2. WriteShort - big-endian on the wire

`OdigoMsg.dll`, 0x10017300, shown in full. The high byte goes out first:

```
10017300  push   ebx
10017301  mov    ebx, DWORD PTR [esp+0x8]    ; destination buffer
10017306  mov    esi, DWORD PTR [esp+0x14]   ; the u16 value
1001730a  mov    eax, esi
10017311  sar    eax, 0x8                    ; take the high byte
10017317  call   0x100172e0                  ; WriteByte(value >> 8)
1001731c  push   esi
1001731f  call   0x100172e0                  ; WriteByte(value & 0xff)
```

One small function settles the byte order of the entire protocol: every
integer on the wire is big-endian. The server's `reader.py` reads and
writes the same way.

## 3. CNwMessageDecoder::Decode - matching the opcode

`OdigoNetProt.dll`, 0x100025a0. When bytes arrive, the decoder reads the
header and walks a chain of registered message classes, comparing the
header's opcode (masked to 16 bits) against each class's expected value
until one matches:

```
1000268c  mov    ecx, DWORD PTR ds:0x10009668 ; next class entry in the chain
10002692  mov    eax, ebx                     ; opcode from the header
10002694  and    eax, 0xffff
10002699  cmp    eax, DWORD PTR [ecx]         ; this class's opcode?
1000269b  jne    0x10002ae4                   ; no match: keep walking / fail
```

A match picks the message class, whose Decode then reads the body fields in
the order its Encode wrote them. The server plays the decoder's role for
client requests in `decode.py`, and its replies must carry opcodes the
client's chain recognizes: response = request + 128.

## 4. CPostingAgent::PostToTarget - encode, measure, compress, queue

`OdigoNetProt.dll`, 0x10005510. Sending a message goes through the message's
own vtable: slot +0x1c is Encode, slot +0x14 is GetDataLength. Right after
encoding, the length decides whether the message gets compressed:

```
1000556c  mov    edx, DWORD PTR [ebx]        ; message vtable
1000556e  push   esi                          ; NULL: allocate a fresh buffer
1000557b  call   DWORD PTR [edx+0x1c]         ; vt+0x1c = Encode
1000557e  mov    edi, eax                     ; the filled buffer
1000558e  call   DWORD PTR [eax+0x14]         ; vt+0x14 = GetDataLength
...
100055b7  call   DWORD PTR [eax+0x14]         ; GetDataLength
100055ba  cmp    eax, 0x12c                   ; 300 bytes
100055bf  jb     0x1000565b                   ; shorter: send uncompressed
```

Messages of 300 bytes or more go through `COdigoCompress::CompressBuffer`
(zlib) before they hit the socket, unless the message is flagged
never-compress. This is the framing and compression the
server implements in `transport.py`, including the compression flag in the
first header byte.

## 5. COdigoEngine: registration response - accepting a new user

`OdigoEngineDll.dll`, 0x10012140 (the registration case of the engine's
message handler). The engine reads RespCode; only 1 means success. It then
stores the assigned ids and adds the user to the client's local storage:

```
1001215f  call   DWORD PTR ds:0x100456f4     ; imported: GetRespCode
1001216b  cmp    al, 0x1                      ; 1 = success
1001216d  jne    0x10012627                   ; anything else: failure dialog
10012173  call   DWORD PTR ds:0x100456f0     ; CRegistrationDetails::GetUserDetails
1001219d  call   edi                          ; CNwRegistrationResponseMessage::GetUserID
100121a2  call   DWORD PTR ds:0x10045760     ; store the user id in the details
100121aa  call   DWORD PTR ds:0x100456e8     ; GetRegID
100121b3  call   DWORD PTR ds:0x1004575c     ; store the registration id too
100121c6  call   edi                          ; GetUserID
100121cf  call   DWORD PTR ds:0x100464dc     ; CDataStorage::AddUser
100121d5  test   eax, eax                     ; 0 = that id already exists
100121d7  jne    0x1001220a
```

The last check is why the server must never reuse a user id: the client
keeps every user it ever registered, and `AddUser` rejects an id it already
has, which the client shows as error E012. The server's id allocation lives
in `store.py` (`first_user_id`), the response itself in `handlers.py`.

## Where these fit

Client request in: `decode.py` (3) parses the header that (1) wrote, with
the byte order from (2). Server response out: `transport.py` (4) frames and
compresses, `messages.py` / `responses.py` lay out fields the way each
class's Encode/Decode pair expects, and `handlers.py` (5) sends values the
engine's checks accept.
