; WebSocket helpers: client key generation and accept computation

OPTION PROLOGUE:none
OPTION EPILOGUE:none

EXTERN rng_bytes:PROC
EXTERN base64_encode_heap:PROC
EXTERN sha1_hash:PROC
EXTERN heap_alloc:PROC
EXTERN heap_free:PROC
EXTERN mem_cpy:PROC
EXTERN str_len:PROC
EXTERN log_cstrln:PROC
EXTERN log_ptr64:PROC
EXTERN tls_send_encrypted:PROC
EXTERN tls_recv_decrypted:PROC

PUBLIC ws_make_client_key_heap
PUBLIC ws_compute_accept_heap
PUBLIC ws_send_frame
PUBLIC ws_read_frame

.data
    ws_guid db "258EAFA5-E914-47DA-95CA-C5AB0DC85B11", 0
    wca_msg_len     db "wca: len computed",0
    wca_msg_alloc   db "wca: tmp allocated",0
    wca_msg_copy1   db "wca: key copied",0
    wca_msg_copy2   db "wca: guid copied",0
    wca_msg_sha_ok  db "wca: sha1 ok",0
    wca_msg_b64_ok  db "wca: base64 ok",0
    wca_msg_enter   db "wca: enter",0
    wca_msg_print   db "wca: printing key",0
    wca_msg_printok db "wca: printed key",0
    wca_msg_before_sha db "wca: before sha1",0
    wca_msg_no_nul  db "wca: key missing NUL (1024 scan)",0
    wca_msg_len_bnd db "wca: len (bounded) computed",0
    wmk_msg_enter   db "wmk: enter",0
    wmk_msg_rng_ok  db "wmk: rng ok",0
    wmk_msg_b64_ok  db "wmk: b64 ok",0
    wmk_msg_ret     db "wmk: ret",0
    wmk_msg_nul_ok  db "wmk: key NUL found",0
    wmk_msg_no_nul  db "wmk: key missing NUL",0
    wmk_msg_ptr     db "wmk: key ptr",0
    wca_msg_ptr     db "wca: key ptr",0

.code
; int ws_make_client_key_heap(char** outKeyB64)
; RCX=&outKeyB64
ws_make_client_key_heap PROC
    sub     rsp, 38h                 ; 32 shadow + 16 local, keep alignment
    mov     [rsp+30h], rcx           ; save &outKeyB64
    lea     rcx, wmk_msg_enter
    call    log_cstrln
    ; Fill 16 random bytes at [rsp+20h]
    lea     rcx, [rsp+20h]
    mov     edx, 16
    call    rng_bytes                ; NTSTATUS in EAX
    test    eax, eax
    jnz     wmk_done                 ; propagate NTSTATUS (non-zero is error)
    lea     rcx, wmk_msg_rng_ok
    call    log_cstrln
    ; Base64 encode into heap string
    lea     rcx, [rsp+20h]
    mov     edx, 16
    mov     r8,  [rsp+30h]
    call    base64_encode_heap       ; returns Win32 error (0 on success)
    lea     rcx, wmk_msg_b64_ok
    call    log_cstrln
    ; Debug: pointer value of generated key
    mov     rax, [rsp+30h]           ; &outKeyB64
    mov     rax, [rax]               ; key ptr
    mov     [rsp+28h], rax           ; save across logging call
    lea     rcx, wmk_msg_ptr
    call    log_cstrln
    mov     rcx, [rsp+28h]
    call    log_ptr64
    ; Skip bounded NUL scan here to avoid potential faults; validate in consumer
wmk_done:
    lea     rcx, wmk_msg_ret
    call    log_cstrln
    add     rsp, 38h
    ret
ws_make_client_key_heap ENDP

; int ws_compute_accept_heap(const char* keyB64, char** outAcceptB64)
; RCX=keyB64, RDX=&outAcceptB64
ws_compute_accept_heap PROC
    sub     rsp, 78h                 ; 32 shadow + temps
    ; Save inputs
    mov     [rsp+70h], rcx           ; keyB64
    mov     [rsp+68h], rdx           ; &out

    ; len = bounded scan up to 1024 to ensure NUL present (debug)
    lea     rcx, wca_msg_enter
    call    log_cstrln
    ; Log key pointer value at entry
    mov     rcx, [rsp+70h]
    lea     rdx, wca_msg_ptr
    ; print label then pointer
    mov     rcx, rdx
    call    log_cstrln
    mov     rcx, [rsp+70h]
    call    log_ptr64
    mov     rax, [rsp+70h]           ; p = keyB64
    xor     r9, r9                   ; len counter
    mov     ecx, 1024                ; bound
bn_scan:
    cmp     byte ptr [rax], 0
    je      bn_found
    inc     rax
    inc     r9
    dec     ecx
    jnz     bn_scan
    ; not found -> log and fail fast
    lea     rcx, wca_msg_no_nul
    call    log_cstrln
    mov     eax, 87                  ; ERROR_INVALID_PARAMETER
    add     rsp, 78h
    ret
bn_found:
    mov     [rsp+60h], r9            ; save len
    lea     rcx, wca_msg_len_bnd
    call    log_cstrln

    ; total = len + 36
    mov     r10, [rsp+60h]
    add     r10, 36
    mov     dword ptr [rsp+50h], r10d   ; preserve total across calls
    ; tmp = heap_alloc(total)
    mov     rcx, r10
    call    heap_alloc
    test    rax, rax
    jz      wca_oom
    mov     [rsp+58h], rax           ; tmp
    lea     rcx, wca_msg_alloc
    call    log_cstrln

    ; copy key into tmp
    mov     rcx, [rsp+58h]           ; dst
    mov     rdx, [rsp+70h]           ; src
    mov     r8,  [rsp+60h]           ; len
    call    mem_cpy
    lea     rcx, wca_msg_copy1
    call    log_cstrln

    ; copy GUID after key
    mov     rcx, [rsp+58h]           ; dst = tmp  
    add     rcx, [rsp+60h]           ; dst = tmp + len
    lea     rdx, ws_guid
    mov     r8,  36
    call    mem_cpy
    lea     rcx, wca_msg_copy2
    call    log_cstrln

    ; sha1 over tmp..tmp+total into local 20-byte buffer at [rsp+40h]
    lea     rcx, wca_msg_before_sha
    call    log_cstrln
    mov     rcx, [rsp+58h]
    mov     edx, dword ptr [rsp+50h]
    lea     r8,  [rsp+40h]
    call    sha1_hash
    test    eax, eax
    jnz     wca_fail
    lea     rcx, wca_msg_sha_ok
    call    log_cstrln

    ; base64 encode the 20-byte hash
    lea     rcx, [rsp+40h]
    mov     edx, 20
    mov     r8,  [rsp+68h]           ; &out
    call    base64_encode_heap
    mov     r9d, eax
    test    r9d, r9d
    jnz     wca_after_free
    lea     rcx, wca_msg_b64_ok
    call    log_cstrln

wca_after_free:
    ; free tmp
    mov     rcx, [rsp+58h]
    call    heap_free

    mov     eax, r9d
    add     rsp, 78h
    ret

wca_oom:
    mov     eax, 8                   ; ERROR_NOT_ENOUGH_MEMORY
    add     rsp, 78h
    ret

wca_fail:
    ; free tmp and return NTSTATUS from sha1_hash
    mov     dword ptr [rsp+38h], eax   ; save status in local
    mov     rcx, [rsp+58h]
    call    heap_free
    mov     eax, dword ptr [rsp+38h]
    add     rsp, 78h
    ret
ws_compute_accept_heap ENDP

; int ws_send_frame(TLSContext* ctx, int opcode, const char* payload, uint32_t len)
ws_send_frame PROC
    sub rsp, 48h
    ; Save args
    mov [rsp+50h], rcx ; ctx
    mov [rsp+58h], edx ; opcode
    mov [rsp+60h], r8  ; payload
    mov [rsp+68h], r9d ; len

    ; Calculate header size
    ; Base = 2 + 4 (mask) = 6
    ; If len > 125: +2 (short) = 8
    ; If len > 65535: +8 (long) = 14 (Not implemented for MVP)

    mov eax, 6
    cmp r9d, 125
    jbe wsf_alloc
    add eax, 2 ; +2 bytes for 16-bit len
wsf_alloc:
    mov r10d, eax ; header_len
    add r10d, r9d ; total = header + payload
    
    mov rcx, r10
    call heap_alloc
    test rax, rax
    jz wsf_err
    mov [rsp+20h], rax ; buffer

    ; Build Header
    mov r11, rax
    ; Byte 0: FIN(1) | Opcode
    mov edx, [rsp+58h]
    or  dl, 80h        ; FIN=1
    mov byte ptr [r11], dl

    ; Byte 1: MASK(1) | Len
    ; If len <= 125:
    mov r8d, [rsp+68h] ; len
    cmp r8d, 125
    jbe wsf_len_small
    ; Len > 125 -> Use 126
    mov byte ptr [r11+1], 0FEh ; 1|126 = 254 = 0xFE
    ; Write 16-bit len (Big Endian) at +2
    ; xchg al, ah for endian swap
    mov eax, r8d
    xchg al, ah
    mov word ptr [r11+2], ax
    add r11, 4 ; Advance 2+2
    jmp wsf_mask
wsf_len_small:
    or  r8b, 80h       ; MASK=1
    mov byte ptr [r11+1], r8b
    add r11, 2

wsf_mask:
    ; Generate 4-byte mask at [r11]
    mov [rsp+30h], r11 ; save ptr to mask
    mov rcx, r11
    mov edx, 4
    call rng_bytes
    
    ; Apply Mask
    mov r11, [rsp+30h] ; mask key ptr
    mov r10d, [r11]    ; mask key (4 bytes)
    add r11, 4         ; payload dest

    mov rsi, [rsp+60h] ; payload src
    mov ecx, [rsp+68h] ; len
    
    ; Simple XOR loop
    xor rdx, rdx
wsf_xor_loop:
    cmp rdx, rcx
    je  wsf_send
    
    mov al, byte ptr [rsi+rdx]
    mov r8, rdx
    and r8, 3
    mov r9, [rsp+30h]
    mov r8b, byte ptr [r9+r8]
    xor al, r8b
    mov byte ptr [r11+rdx], al
    inc rdx
    jmp wsf_xor_loop

wsf_send:
    ; Send Buffer
    mov rax, [rsp+20h] ; buffer start
    mov r8d, [rsp+68h] ; payload len
    mov r9, r11
    sub r9, rax        ; header size
    add r8d, r9d       ; total

    mov rcx, [rsp+50h] ; ctx
    mov rdx, rax       ; buffer
    ; r8d set
    call tls_send_encrypted
    
    ; Free
    mov [rsp+38h], rax ; save rc
    mov rcx, [rsp+20h]
    call heap_free
    mov eax, [rsp+38h]
    add rsp, 48h
    ret

wsf_err:
    mov eax, -1
    add rsp, 48h
    ret
ws_send_frame ENDP

; int ws_read_frame(TLSContext* ctx, char* out_buf, uint32_t max_len, int* out_opcode)
; Returns payload length, or -1 on error.
ws_read_frame PROC
    sub rsp, 68h
    mov [rsp+70h], rcx ; ctx
    mov [rsp+78h], rdx ; out_buf
    mov [rsp+80h], r8  ; max_len
    mov [rsp+88h], r9  ; out_opcode

    ; Alloc temp buf for frame (Header + Payload)
    mov rcx, 16384
    call heap_alloc
    test rax, rax
    jz wrf_oom
    mov [rsp+50h], rax ; tmp_buf

    ; Recv decrypted (Get the WS frame)
    mov rcx, [rsp+70h]
    mov rdx, [rsp+50h]
    mov r8d, 16384
    call tls_recv_decrypted
    
    test eax, eax
    jle wrf_recv_err ; 0 or -1
    mov [rsp+40h], eax ; frame_len

    ; Parse Header
    mov rsi, [rsp+50h] ; tmp_buf
    ; Byte 0: FIN | Opcode
    mov al, [rsi]
    and al, 0Fh        ; Opcode
    mov r9, [rsp+88h]
    mov [r9], eax      ; *out_opcode = opcode

    ; Byte 1: Mask | Len
    mov al, [rsi+1]
    and al, 7Fh        ; Len (Mask bit ignored)
    movzx r10d, al     ; payload len
    
    mov r11, 2         ; header size so far
    
    cmp r10d, 126
    jne wrf_len_check
    ; 126 -> Read 2 bytes (Big Endian)
    mov ax, [rsi+2]
    xchg al, ah
    movzx r10d, ax
    add r11, 2
    jmp wrf_copy

wrf_len_check:
    cmp r10d, 127
    jne wrf_copy
    jmp wrf_err

wrf_copy:
    ; Check max_len
    mov r8d, [rsp+80h]
    cmp r10d, r8d
    cmovg r10d, r8d    ; Clamp to max_len

    mov rcx, [rsp+78h] ; dst = out_buf
    lea rdx, [rsi+r11] ; src = tmp + header
    mov r8, r10        ; len
    
    ; Save r10 (return val)
    mov [rsp+48h], r10
    call mem_cpy
    
    ; Free tmp
    mov rcx, [rsp+50h]
    call heap_free
    
    mov eax, [rsp+48h] ; return len
    add rsp, 68h
    ret

wrf_recv_err:
    mov [rsp+40h], eax ; save error
    mov rcx, [rsp+50h]
    call heap_free
    mov eax, [rsp+40h] ; restore error
    add rsp, 68h
    ret

wrf_oom:
    mov eax, -2
    add rsp, 68h
    ret

wrf_err:
    mov rcx, [rsp+50h]
    call heap_free
    mov eax, -3
    add rsp, 68h
    ret
ws_read_frame ENDP

END