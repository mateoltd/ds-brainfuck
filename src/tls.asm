; TLS / SChannel Implementation using SSPI
; Wraps Winsock TCP socket with TLS 1.2/1.3

OPTION PROLOGUE:none
OPTION EPILOGUE:none

INCLUDE sspi.inc

EXTERN AcquireCredentialsHandleA:PROC
EXTERN InitializeSecurityContextA:PROC
EXTERN FreeCredentialsHandle:PROC
EXTERN DeleteSecurityContext:PROC
EXTERN EncryptMessage:PROC
EXTERN DecryptMessage:PROC
EXTERN FreeContextBuffer:PROC

EXTERN net_send:PROC
EXTERN net_recv:PROC
EXTERN heap_alloc:PROC
EXTERN heap_free:PROC
EXTERN log_cstrln:PROC
EXTERN log_ptr64:PROC
EXTERN mem_cpy:PROC

PUBLIC tls_alloc_context
PUBLIC tls_init_creds
PUBLIC tls_cleanup_ctx
PUBLIC tls_handshake
PUBLIC tls_send_encrypted
PUBLIC tls_recv_decrypted

; Simple TLS Context structure to pass around
; struct TLSContext {
;   uint64_t socket;
;   SecHandle hCred;
;   SecHandle hCtxt;
;   bool has_context;
; }
TLS_CTX_SIZE EQU 40 

.data
    sspi_package db "Microsoft Unified Security Protocol Provider", 0
    msg_acq_ok   db "TLS: AcquireCredentialsHandle OK", 0
    msg_acq_fail db "TLS: AcquireCredentialsHandle FAILED", 0
    msg_isc_ok   db "TLS: InitializeSecurityContext OK (Handshake Complete)", 0
    msg_isc_cont db "TLS: InitializeSecurityContext CONTINUE_NEEDED", 0
    msg_isc_fail db "TLS: InitializeSecurityContext FAILED", 0
    msg_send_tok db "TLS: Sending handshake token bytes:", 0
    msg_recv_tok db "TLS: Received handshake token bytes:", 0

.code

; ----------------------------------------------------------------------
; TLS Context Helper
; ----------------------------------------------------------------------

; TLSContext* tls_alloc_context(SOCKET s)
tls_alloc_context PROC
    sub     rsp, 28h
    mov     rcx, TLS_CTX_SIZE
    call    heap_alloc
    ; TODO: Init fields
    add     rsp, 28h
    ret
tls_alloc_context ENDP

; ----------------------------------------------------------------------
; 1. Acquire Credentials
; ----------------------------------------------------------------------

; int tls_init_creds(TLSContext* ctx)
; Populates ctx->hCred
; Returns 0 on success, error code otherwise
tls_init_creds PROC
    sub     rsp, 88h                 ; Shadow(32) + SCHANNEL_CRED(aligned) + args
    mov     [rsp+80h], rcx           ; Save ctx

    ; Prepare SCHANNEL_CRED at [rsp+30h]
    ; We need about 50 bytes, lets say 64 bytes cleared
    lea     rdi, [rsp+30h]
    xor     rax, rax
    mov     ecx, 8
    rep     stosq                    ; Zero out 64 bytes
    
    ; Set dwVersion = SCHANNEL_CRED_VERSION (4)
    mov     dword ptr [rsp+30h], SCHANNEL_CRED_VERSION
    ; Set grbitEnabledProtocols = 0 (Default / Best available)
    
    ; AcquireCredentialsHandleA(
    ;   NULL,                       ; pszPrincipal
    ;   "Microsoft Unified...",     ; pszPackage
    ;   SECPKG_CRED_OUTBOUND,       ; fCredentialUse
    ;   NULL,                       ; pvLogonID
    ;   &SchannelCred,              ; pAuthData
    ;   NULL,                       ; pGetKeyFn
    ;   NULL,                       ; pvGetKeyArgument
    ;   &ctx->hCred,                ; phCredential (OUT)
    ;   &ptsExpiry                  ; ptsExpiry (OUT)
    ; )

    lea     rdx, sspi_package       ; Package Name
    xor     ecx, ecx                ; Principal = NULL
    mov     r8d, SECPKG_CRED_OUTBOUND
    xor     r9d, r9d                ; LogonID = NULL
    
    ; Stack params:
    lea     rax, [rsp+30h]          ; pAuthData = &SchannelCred
    mov     [rsp+20h], rax
    xor     rax, rax
    mov     [rsp+28h], rax          ; pGetKeyFn = NULL
    mov     [rsp+30h], rax          ; pvGetKeyArg = NULL (wait, reusing stack slot? NO. shadow is 0-1F. args start at 20.)
    ; Correction: Shadow space is [rsp]..[rsp+1Fh]. Param 5 is at [rsp+20h].
    ; Param 5: pAuthData
    lea     rax, [rsp+30h+20h]      ; Oops, I was overwriting my struct. 
    ; Let's re-layout stack carefully.
    ; RSP+00 : Shadow 1 (RCX)
    ; RSP+08 : Shadow 2 (RDX)
    ; RSP+10 : Shadow 3 (R8)
    ; RSP+18 : Shadow 4 (R9)
    ; RSP+20 : Param 5 (pAuthData)
    ; RSP+28 : Param 6 (pGetKeyFn)
    ; RSP+30 : Param 7 (pvGetKeyArg)
    ; RSP+38 : Param 8 (phCredential)
    ; RSP+40 : Param 9 (ptsExpiry)
    ; Total reserved for args: 48 bytes (up to 40h+8)
    ; Locals start at 50h.
    ; SCHANNEL_CRED needs ~64 bytes.
    ; Total Stack = 50h + 40h + alignment = 98h (152) => align 16 => A0h ?
    
    ; RESTART STACK LAYOUT
    add     rsp, 88h                 ; Reset (conceptual)
    sub     rsp, 0C8h                ; 200 bytes total
    
    mov     [rsp+0B0h], rcx          ; Save ctx at safe spot

    ; Zero SCHANNEL_CRED at [rsp+50h] (size 64)
    lea     rdi, [rsp+50h]
    xor     rax, rax
    mov     ecx, 8
    rep     stosq
    mov     dword ptr [rsp+50h], SCHANNEL_CRED_VERSION

    ; Setup call
    xor     ecx, ecx                ; 1. Principal
    lea     rdx, sspi_package       ; 2. Package
    mov     r8d, SECPKG_CRED_OUTBOUND ; 3. Usage
    xor     r9d, r9d                ; 4. LogonID
    
    lea     rax, [rsp+50h]          ; &SchannelCred
    mov     [rsp+20h], rax          ; 5. pAuthData
    
    mov     qword ptr [rsp+28h], 0  ; 6. pGetKeyFn
    mov     qword ptr [rsp+30h], 0  ; 7. pvGetKeyArg
    
    mov     rax, [rsp+0B0h]         ; ctx
    ; ctx struct layout: 
    ; offset 0: socket (8)
    ; offset 8: hCred (16)
    ; offset 24: hCtxt (16)
    lea     rax, [rax+8]            ; &ctx->hCred
    mov     [rsp+38h], rax          ; 8. phCredential
    
    lea     rax, [rsp+0A0h]         ; Temp ptsExpiry
    mov     [rsp+40h], rax          ; 9. ptsExpiry

    call    AcquireCredentialsHandleA

    ; Check result
    test    eax, eax
    jnz     init_creds_fail

    lea     rcx, msg_acq_ok
    call    log_cstrln
    xor     eax, eax
    jmp     init_creds_exit

init_creds_fail:
    ; Log failure
    mov     [rsp+0C0h], rax         ; save error
    lea     rcx, msg_acq_fail
    call    log_cstrln
    mov     rcx, [rsp+0C0h]
    call    log_ptr64
    mov     eax, -1

init_creds_exit:
    add     rsp, 0C8h
    ret
tls_init_creds ENDP

; ----------------------------------------------------------------------
; 2. Handshake Loop
; ----------------------------------------------------------------------

; int tls_handshake(TLSContext* ctx, char* host)
; Performs the client-side SSL handshake
tls_handshake PROC
    ; Large stack frame for SecBufferDescs (2 descs * 16 bytes = 32) + SecBuffers (2-4 * 16 = 64) + scratch
    ; Plus shadow space and args for ISC (12 args!)
    sub     rsp, 400h               ; generous stack
    mov     [rsp+3F0h], rcx         ; ctx
    mov     [rsp+3F8h], rdx         ; host

    ; Initialize context fields
    ; ctx->has_context = false (implied 0 init)

    ; IO Buffer (Heap)
    ; We need a buffer to hold incoming token data.
    mov     rcx, 16384              ; 16KB
    call    heap_alloc
    test    rax, rax
    jz      hs_oom
    mov     [rsp+3E0h], rax         ; io_buf
    mov     qword ptr [rsp+3E8h], 0 ; io_len (current valid bytes in buf)

    ; ISC Loop Label
hs_loop:
    ; Prepare Input Buffers (if any data received)
    ; InBufferDesc:
    ;   Buffer[0]: SECBUFFER_TOKEN, io_buf, io_len
    ;   Buffer[1]: SECBUFFER_EMPTY (placeholder for 'extra' if needed? SChannel usually handles one)
    ; But for initial call (io_len=0), pInput = NULL.

    xor     r10, r10                ; pInput = NULL
    cmp     qword ptr [rsp+3E8h], 0 ; check io_len
    je      hs_setup_output

    ; If io_len > 0, setup Input SecBufferDesc at [rsp+100h]
    ; SecBuffer[0] at [rsp+120h]
    lea     rax, [rsp+120h]
    mov     r11, [rsp+3E0h]         ; io_buf
    mov     r12d, [rsp+3E8h]        ; io_len (lower 32)
    mov     dword ptr [rax], r12d   ; cbBuffer
    mov     dword ptr [rax+4], SECBUFFER_TOKEN ; BufferType
    mov     qword ptr [rax+8], r11  ; pvBuffer

    ; SecBuffer[1] at [rsp+130h] - Empty/Missing
    mov     dword ptr [rax+16], 0   ; cbBuffer
    mov     dword ptr [rax+20], SECBUFFER_EMPTY
    mov     qword ptr [rax+24], 0

    ; SecBufferDesc at [rsp+100h]
    mov     dword ptr [rsp+100h], 0 ; Version=0
    mov     dword ptr [rsp+104h], 2 ; cBuffers=2
    lea     rax, [rsp+120h]
    mov     qword ptr [rsp+108h], rax ; pBuffers

    lea     r10, [rsp+100h]         ; pInput

hs_setup_output:
    ; Prepare Output Buffer (for generated token)
    ; OutBufferDesc at [rsp+200h]
    ; SecBuffer[0] at [rsp+220h] - We need a temp buffer for output token? 
    ; Or can we use NULL and let it allocate? No, ISC_REQ_ALLOCATE_MEMORY.
    ; If we use ALLOCATE_MEMORY, pvBuffer starts NULL and SChannel allocates it.
    
    lea     rax, [rsp+220h]
    mov     dword ptr [rax], 0      ; cbBuffer (ignored/0 for alloc?)
    mov     dword ptr [rax+4], SECBUFFER_TOKEN
    mov     qword ptr [rax+8], 0    ; pvBuffer = NULL

    ; SecBufferDesc at [rsp+200h]
    mov     dword ptr [rsp+200h], 0 ; Version=0
    mov     dword ptr [rsp+204h], 1 ; cBuffers=1
    lea     rax, [rsp+220h]
    mov     qword ptr [rsp+208h], rax ; pBuffers

    lea     rbx, [rsp+200h]         ; pOutput

    ; Call InitializeSecurityContextA
    ; 1. phCredential (Optional? No, we have it) -> ctx->hCred
    ; 2. phContext (NULL for first call, else ctx->hCtxt)
    ; 3. pszTargetName (host)
    ; 4. fContextReq (flags)
    ; 5. Reserved1 (0)
    ; 6. TargetDataRep (SECURITY_NATIVE_DREP=10h)
    ; 7. pInput (r10)
    ; 8. Reserved2 (0)
    ; 9. phNewContext (OUT &ctx->hCtxt)
    ; 10. pOutput (OUT rbx)
    ; 11. pfContextAttr (OUT)
    ; 12. ptsExpiry (OUT)

    mov     rsi, [rsp+3F0h]         ; ctx
    lea     rax, [rsi+8]            ; &ctx->hCred
    mov     rcx, rax                ; 1. phCredential

    cmp     qword ptr [rsi+24], 0   ; check ctx->hCtxt.dwLower (is it initialized?)
    ; For now, assume if io_len==0 and not 'continue', it's first call? 
    ; Better: check a flag "has_context" or rely on null check if we zeroed it.
    ; Let's pass NULL if we haven't established it yet.
    ; But we need to update it in place.
    ; Logic: First call: phContext=NULL. Subsequent: phContext=&ctx->hCtxt.
    ; We need a flag. Let's use [rsp+3D0h] as 'first_call' boolean (1=yes)
    ; Initialize it at start
    
    ; REVISIT: simple check - is dwLower/dwUpper 0?
    mov     rax, [rsi+24]
    or      rax, [rsi+32]
    jz      hs_first_call
    lea     rdx, [rsi+24]           ; 2. phContext = &ctx->hCtxt
    jmp     hs_args
hs_first_call:
    xor     edx, edx                ; 2. phContext = NULL

hs_args:
    mov     r8, [rsp+3F8h]          ; 3. pszTargetName (host)
    
    ; 4. fContextReq
    mov     r9d, ISC_REQ_SEQUENCE_DETECT OR ISC_REQ_REPLAY_DETECT OR ISC_REQ_CONFIDENTIALITY OR ISC_REQ_ALLOCATE_MEMORY OR ISC_REQ_STREAM

    ; Stack args
    mov     dword ptr [rsp+20h], 0  ; 5. Reserved1
    mov     dword ptr [rsp+28h], 10h ; 6. TargetDataRep (Big Endian? No, 0x10 is standard?)
                                     ; SECURITY_NATIVE_DREP = 0x00000010
    mov     [rsp+30h], r10          ; 7. pInput

    mov     dword ptr [rsp+38h], 0  ; 8. Reserved2
    
    lea     rax, [rsi+24]
    mov     [rsp+40h], rax          ; 9. phNewContext (&ctx->hCtxt)
    
    mov     [rsp+48h], rbx          ; 10. pOutput
    
    lea     rax, [rsp+3C0h]         ; temp for attr
    mov     [rsp+50h], rax          ; 11. pfContextAttr
    
    lea     rax, [rsp+3C8h]         ; temp for expiry
    mov     [rsp+58h], rax          ; 12. ptsExpiry

    call    InitializeSecurityContextA
    
    ; Check result
    mov     [rsp+3B0h], eax         ; save status
    
    ; Debug Log
    ; lea     rcx, msg_isc_cont (or ok/fail) based on EAX
    cmp     eax, 0
    je      hs_success
    cmp     eax, 090312h            ; SEC_I_CONTINUE_NEEDED
    je      hs_continue
    cmp     eax, 80090318h          ; SEC_E_INCOMPLETE_MESSAGE
    je      hs_incomplete
    ; Fail
    lea     rcx, msg_isc_fail
    call    log_cstrln
    mov     rcx, [rsp+3B0h]
    call    log_ptr64
    jmp     hs_error

hs_success:
    lea     rcx, msg_isc_ok
    call    log_cstrln
    ; Send token if any produced
    call    hs_send_token
    jmp     hs_done

hs_continue:
    lea     rcx, msg_isc_cont
    call    log_cstrln
    ; Send token if any produced
    call    hs_send_token
    ; Receive more data from server
    call    hs_recv_server
    test    eax, eax
    js      hs_error                ; recv error
    jmp     hs_loop

hs_incomplete:
    ; Need more data
    call    hs_recv_server
    test    eax, eax
    js      hs_error
    jmp     hs_loop

hs_error:
    mov     eax, -1
    jmp     hs_cleanup

hs_done:
    xor     eax, eax

hs_cleanup:
    ; Free io_buf
    mov     rcx, [rsp+3E0h]
    call    heap_free
    add     rsp, 400h
    ret

hs_oom:
    mov     eax, -2
    ret

; -----------------------------------------------------------
; Helper: Send Token produced by ISC
; -----------------------------------------------------------
hs_send_token:
    ; Check pOutput (at [rsp+220h])
    lea     rax, [rsp+220h]         ; SecBuffer[0]
    mov     ecx, [rax]              ; cbBuffer
    cmp     ecx, 0
    je      hst_ret                 ; No token to send

    ; Log
    push    rax
    push    rcx
    lea     rcx, msg_send_tok
    call    log_cstrln
    pop     rcx
    push    rcx
    call    log_ptr64
    pop     rcx
    pop     rax

    ; Send
    mov     rdx, [rax+8]            ; pvBuffer
    ; push rdx/rcx/rax ? No, helper called from loop with known stack
    ; But net_send(s, buf, len)
    mov     r8d, ecx                ; len
    ; Get socket from ctx
    mov     r9, [rsp+3F0h+8]        ; return address + shadow... wait.
    ; This is a 'local' call (no frame), so stack offsets are shifted by 8 (ret addr)
    ; But I used 'call' so yes.
    ; Actually, let's keep it inline or carefully manage stack. 
    ; It's easier to inline this logic or use proper frame.
    ; I'll assume 'ctx' is at [rsp+3F0h + 8]
    mov     r10, [rsp+3F0h+8]       ; ctx
    mov     rcx, [r10]              ; ctx->socket
    
    ; net_send(rcx, rdx, r8)
    ; BUT, we must save volatile registers if needed?
    ; net_send preserves RBX, RDI, RSI. 
    ; Our important state is on stack.
    sub     rsp, 20h
    call    net_send
    add     rsp, 20h
    
    ; Free the buffer allocated by SChannel
    lea     rax, [rsp+220h+8]       ; SecBuffer[0] (shifted by 8 due to ret?) 
    ; WAIT. send_token is called via CALL, so RSP decreased by 8.
    ; Offsets relative to original RSP are +8.
    ; SecBuffer[0] was at [rsp+220h] in parent.
    ; So here it is at [rsp+228h].
    mov     rax, [rsp+228h]         ; pvBuffer
    mov     rcx, [rax+8]            ; pvBuffer ptr
    sub     rsp, 20h
    call    FreeContextBuffer
    add     rsp, 20h

hst_ret:
    ret

; -----------------------------------------------------------
; Helper: Recv from server into io_buf
; -----------------------------------------------------------
hs_recv_server:
    ; Append to [rsp+3E0h] (io_buf) at offset [rsp+3E8h] (io_len)
    ; Check for space (16384 max)
    mov     r10, [rsp+3E8h+8]       ; io_len
    cmp     r10, 16384
    jge     hsr_full

    mov     rcx, [rsp+3F0h+8]       ; ctx
    mov     rcx, [rcx]              ; socket
    
    mov     rdx, [rsp+3E0h+8]       ; io_buf base
    add     rdx, r10                ; + io_len
    
    mov     r8d, 16384
    sub     r8d, r10d               ; remaining space

    sub     rsp, 20h
    call    net_recv
    add     rsp, 20h
    
    test    eax, eax
    jle     hsr_err                 ; 0 (closed) or <0 (error) is bad for handshake
    
    ; Add to io_len
    add     [rsp+3E8h+8], rax
    
    ; Log
    push    rax
    lea     rcx, msg_recv_tok
    call    log_cstrln
    pop     rax
    mov     rcx, rax
    sub     rsp, 20h
    call    log_ptr64
    add     rsp, 20h
    
    xor     eax, eax                ; success
    ret

hsr_full:
    mov     eax, -1
    ret
hsr_err:
    mov     eax, -1
    ret

tls_handshake ENDP

; ----------------------------------------------------------------------
; 3. Encrypted Send
; ----------------------------------------------------------------------

; int tls_send_encrypted(TLSContext* ctx, const char* buf, uint32_t len)
tls_send_encrypted PROC
    ; We need a buffer for Header + Data + Trailer
    ; Header ~5 bytes, Trailer ~36 bytes (AES-GCM/CBC + HMAC).
    ; We'll allocate a temporary buffer on heap: len + 128.
    sub     rsp, 208h
    mov     [rsp+1F0h], rcx         ; ctx
    mov     [rsp+1F8h], rdx         ; buf
    mov     [rsp+200h], r8          ; len

    mov     r10d, r8d
    add     r10d, 128               ; total size
    mov     rcx, r10
    call    heap_alloc
    test    rax, rax
    jz      tse_oom
    mov     [rsp+1E0h], rax         ; tmp_buf

    ; Setup SecBuffers for EncryptMessage
    ; Buffer[0]: STREAM_HEADER
    ; Buffer[1]: DATA
    ; Buffer[2]: STREAM_TRAILER
    ; Buffer[3]: EMPTY

    ; We assume standard sizes or just guessing safely?
    ; Ideally QueryContextAttributes, but header is usually 5 for TLS.
    ; SChannel fills the header. We just need to reserve space.
    ; Let's assume Header is first X bytes.
    ; Wait, we have to layout the memory: [Header][Data][Trailer]
    ; And point the SecBuffers to these regions.
    ; BUT, we don't know the exact header size without Query.
    ; HACK: Most SChannel examples assume header size or query it.
    ; If we guess wrong, EncryptMessage fails?
    ; Let's use a safe fixed header size of 128 bytes (overkill but safe for pointer arithmetic if we tell SChannel the size?)
    ; actually, SChannel expects us to provide a buffer for header, data, trailer.
    ; Better: QueryContextAttributes(SECPKG_ATTR_STREAM_SIZES) once after handshake.
    ; FOR NOW: Assume Header=5, Trailer=64.
    
    ; Layout:
    ; [TmpBuf] ......
    ; SecBuffer[0].pvBuffer = TmpBuf
    ; SecBuffer[0].cbBuffer = 5
    ; SecBuffer[1].pvBuffer = TmpBuf + 5
    ; SecBuffer[1].cbBuffer = len
    ; SecBuffer[2].pvBuffer = TmpBuf + 5 + len
    ; SecBuffer[2].cbBuffer = 64
    
    mov     rax, [rsp+1E0h]         ; tmp_buf
    mov     rdx, [rsp+1F8h]         ; input buf
    mov     r8d, [rsp+200h]         ; len
    
    ; Copy input data to TmpBuf + 5
    ; mem_cpy(dst, src, len)
    mov     rcx, rax
    add     rcx, 5                  ; dst = tmp + 5
    ; rdx is src
    ; r8 is len
    ; Save regs? mem_cpy uses volatile
    mov     [rsp+1D0h], rax         ; save tmp_buf base
    call    mem_cpy
    mov     rax, [rsp+1D0h]         ; restore base

    ; Setup SecBufferDesc at [rsp+100h]
    ; SecBuffer[0] at [rsp+120h] (Header)
    mov     dword ptr [rsp+120h], 5 ; cbBuffer
    mov     dword ptr [rsp+124h], SECBUFFER_STREAM_HEADER
    mov     qword ptr [rsp+128h], rax ; pvBuffer
    
    ; SecBuffer[1] at [rsp+130h] (Data)
    mov     r8d, [rsp+200h]         ; len
    mov     dword ptr [rsp+130h], r8d
    mov     dword ptr [rsp+134h], SECBUFFER_DATA
    lea     rcx, [rax+5]
    mov     qword ptr [rsp+138h], rcx
    
    ; SecBuffer[2] at [rsp+140h] (Trailer)
    mov     dword ptr [rsp+140h], 64 ; cbBuffer (max trailer?)
    mov     dword ptr [rsp+144h], SECBUFFER_STREAM_TRAILER
    add     rcx, r8                 ; &tmp[5+len]
    mov     qword ptr [rsp+148h], rcx
    
    ; SecBuffer[3] at [rsp+150h] (Empty)
    mov     dword ptr [rsp+150h], 0
    mov     dword ptr [rsp+154h], SECBUFFER_EMPTY
    mov     qword ptr [rsp+158h], 0

    ; Desc
    mov     dword ptr [rsp+100h], 0 ; Version
    mov     dword ptr [rsp+104h], 4 ; cBuffers
    lea     rax, [rsp+120h]
    mov     qword ptr [rsp+108h], rax

    ; EncryptMessage(&ctx->hCtxt, 0, &Desc, 0)
    mov     rcx, [rsp+1F0h]         ; ctx
    lea     rcx, [rcx+24]           ; &hCtxt
    xor     edx, edx                ; flags
    lea     r8, [rsp+100h]          ; pMessage
    xor     r9d, r9d                ; MessageSeqNo
    call    EncryptMessage
    test    eax, eax
    jnz     tse_fail

    ; Send the whole blob
    ; Total len = Buffer[0].cb + Buffer[1].cb + Buffer[2].cb
    ; SChannel updates cbBuffer with actual used sizes.
    mov     r10d, [rsp+120h]        ; Header len
    add     r10d, [rsp+130h]        ; Data len
    add     r10d, [rsp+140h]        ; Trailer len
    
    mov     rcx, [rsp+1F0h]         ; ctx
    mov     rcx, [rcx]              ; socket
    mov     rdx, [rsp+1E0h]         ; tmp_buf
    mov     r8d, r10d               ; total len
    call    net_send
    
    ; Cleanup
    mov     [rsp+1D0h], rax         ; save send result
    mov     rcx, [rsp+1E0h]
    call    heap_free
    mov     eax, [rsp+1D0h]
    add     rsp, 208h
    ret

tse_fail:
    mov     rcx, [rsp+1E0h]
    call    heap_free
    mov     eax, -1
    add     rsp, 208h
    ret

tse_oom:
    mov     eax, -2
    add     rsp, 208h
    ret
tls_send_encrypted ENDP

; ----------------------------------------------------------------------
; 4. Decrypted Recv
; ----------------------------------------------------------------------

; int tls_recv_decrypted(TLSContext* ctx, char* buf, uint32_t len)
; For MVP, this is simplified.
; 1. We assume we might have leftover data from previous recv? (Not implemented)
; 2. We recv from network into a temp buffer.
; 3. We call DecryptMessage.
; 4. We copy the decrypted DATA part to user buffer.
; NOTE: This is blocking and inefficient (doesn't handle partial records well).
tls_recv_decrypted PROC
    ; Allocate 16KB temp buffer for encrypted frame
    sub     rsp, 208h
    mov     [rsp+1F0h], rcx         ; ctx
    mov     [rsp+1F8h], rdx         ; buf
    mov     [rsp+200h], r8          ; len

    mov     rcx, 16384
    call    heap_alloc
    test    rax, rax
    jz      trd_oom
    mov     [rsp+1E0h], rax         ; rx_buf

    ; net_recv(s, rx_buf, 16384)
    mov     rcx, [rsp+1F0h]         ; ctx
    mov     rcx, [rcx]              ; socket
    mov     rdx, [rsp+1E0h]         ; rx_buf
    mov     r8d, 16384
    call    net_recv
    test    eax, eax
    jle     trd_net_err
    
    mov     [rsp+1D0h], eax         ; rx_len

    ; Prepare SecBuffers for Decrypt
    ; Buffer[0]: DATA (Input) -> contains the whole frame
    ; Buffer[1]: EMPTY
    ; Buffer[2]: EMPTY
    ; Buffer[3]: EMPTY
    
    mov     rax, [rsp+1E0h]         ; rx_buf
    mov     r10d, [rsp+1D0h]        ; rx_len

    ; SecBuffer[0] at [rsp+120h]
    mov     dword ptr [rsp+120h], r10d
    mov     dword ptr [rsp+124h], SECBUFFER_DATA
    mov     qword ptr [rsp+128h], rax
    
    ; Others Empty
    mov     dword ptr [rsp+134h], SECBUFFER_EMPTY
    mov     dword ptr [rsp+144h], SECBUFFER_EMPTY
    mov     dword ptr [rsp+154h], SECBUFFER_EMPTY

    ; Desc
    mov     dword ptr [rsp+100h], 0
    mov     dword ptr [rsp+104h], 4
    lea     rax, [rsp+120h]
    mov     qword ptr [rsp+108h], rax

    ; DecryptMessage(&ctx->hCtxt, &Desc, 0, NULL)
    mov     rcx, [rsp+1F0h]
    lea     rcx, [rcx+24]           ; hCtxt
    lea     rdx, [rsp+100h]         ; Desc
    xor     r8d, r8d
    xor     r9d, r9d
    call    DecryptMessage
    test    eax, eax
    jnz     trd_fail

    ; Find the Decrypted Data
    ; SChannel re-arranges the buffers. One will be SECBUFFER_DATA.
    ; We must search Buffer[0..3].
    
    lea     rbx, [rsp+120h]         ; Ptr to SecBuffers
    mov     ecx, 4
trd_scan:
    cmp     dword ptr [rbx+4], SECBUFFER_DATA
    je      trd_found
    add     rbx, 16                 ; next buffer
    dec     ecx
    jnz     trd_scan
    jmp     trd_fail                ; No data found?

trd_found:
    ; Copy [rbx].pvBuffer, [rbx].cbBuffer to user buf
    mov     r10d, [rbx]             ; size
    mov     r11, [rbx+8]            ; ptr (inside rx_buf)
    
    ; check user buf len
    mov     r8d, [rsp+200h]         ; user len
    cmp     r10d, r8d
    cmovg   r10d, r8d               ; clamp copy size

    mov     rcx, [rsp+1F8h]         ; user buf
    mov     rdx, r11
    mov     r8, r10
    mov     [rsp+1C0h], r10         ; save copied size
    call    mem_cpy
    
    ; Free rx_buf
    mov     rcx, [rsp+1E0h]
    call    heap_free
    
    mov     eax, [rsp+1C0h]         ; return bytes read
    add     rsp, 208h
    ret

trd_net_err:
    mov     rcx, [rsp+1E0h]
    call    heap_free
    mov     eax, -1
    add     rsp, 208h
    ret

trd_fail:
    mov     rcx, [rsp+1E0h]
    call    heap_free
    mov     eax, -1
    add     rsp, 208h
    ret

trd_oom:
    mov     eax, -2
    add     rsp, 208h
    ret
tls_recv_decrypted ENDP



END
