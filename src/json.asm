; Minimal JSON helper for MASM x64
; NOT a full parser. Just "find key and extract value".

OPTION PROLOGUE:none
OPTION EPILOGUE:none

EXTERN str_len:PROC
EXTERN log_cstrln:PROC
EXTERN log_ptr64:PROC

PUBLIC json_get_int

.code

; int json_get_int(const char* json, const char* key, int* outVal)
; Searches for "key": (whitespace) digits
; Returns 1 found, 0 not found
json_get_int PROC
    sub     rsp, 48h
    mov     [rsp+50h], rcx ; json
    mov     [rsp+58h], rdx ; key
    mov     [rsp+60h], r8  ; outVal

    ; 1. Find key in json
    ; We'll do a naive substring search for now (brute force)
    ; Or we should use str_find if available? str_find not in string.asm.
    ; I'll implement naive search here.

    mov     rsi, [rsp+50h] ; json ptr
    mov     rdi, [rsp+58h] ; key ptr
    
    ; Get key len
    mov     rcx, rdi
    call    str_len
    mov     r10, rax       ; key len (klen)
    
jgi_search_loop:
    cmp     byte ptr [rsi], 0
    je      jgi_not_found
    
    ; Check if [rsi] starts with key
    ; str_ncmp(rsi, key, klen)
    ; Wait, we need to match "key" with quotes?
    ; Caller provides key (e.g. "heartbeat_interval").
    ; We search for "heartbeat_interval" OR maybe \"heartbeat_interval\"
    ; To be safe, let's assume caller provides just the name, and we search for "name":
    ; But constructing "name": is annoying.
    ; Let's assume caller passes the exact search string, e.g. \"heartbeat_interval\":
    ; That's easier.
    
    ; Compare [rsi]..[rsi+klen] with key
    mov     rcx, rsi
    mov     rdx, rdi
    mov     r8, r10
    ; call str_ncmp (not exported? It is PUBLIC in string.asm but I need to EXTERN it?)
    ; string.asm has PUBLIC str_ncmp.
    ; I need to EXTERN it. (I missed adding it to EXTERN list above? No I didn't add it)
    ; I'll rely on local cmp loop to avoid call overhead/dependency issues if I didn't verify imports.
    ; I'll write a local cmp loop. 
    
    push    rsi
    push    rdi
    mov     rcx, r10 ; count
jgi_cmp:
    mov     al, [rsi]
    mov     dl, [rdi]
    cmp     al, dl
    jne     jgi_cmp_fail
    inc     rsi
    inc     rdi
    dec     rcx
    jnz     jgi_cmp
    ; Match!
    pop     rdi
    pop     rsi
    add     rsi, r10 ; skip key
    jmp     jgi_parse_val

jgi_cmp_fail:
    pop     rdi
    pop     rsi
    inc     rsi
    jmp     jgi_search_loop

jgi_parse_val:
    ; rsi points after key. Skip whitespace / colon if not part of key
    ; If caller passed \"key\":, we are at value start (maybe spaces).
    
jgi_skip_ws:
    mov     al, [rsi]
    cmp     al, 20h ; space
    je      jgi_ws_next
    cmp     al, 09h ; tab
    je      jgi_ws_next
    cmp     al, 0Ah ; LF
    je      jgi_ws_next
    cmp     al, 0Dh ; CR
    je      jgi_ws_next
    jmp     jgi_read_int
jgi_ws_next:
    inc     rsi
    jmp     jgi_skip_ws

jgi_read_int:
    ; Parse integer at rsi
    ; If 'null', return 0 (or fail?)
    cmp     byte ptr [rsi], 'n'
    je      jgi_not_found ; treat null as not found for now
    
    xor     eax, eax ; accumulator
    xor     ecx, ecx ; digit
    
jgi_digit_loop:
    mov     cl, [rsi]
    sub     cl, '0'
    cmp     cl, 9
    ja      jgi_done_int ; non-digit (comma, brace, space)
    
    imul    eax, 10
    add     eax, ecx
    inc     rsi
    jmp     jgi_digit_loop

jgi_done_int:
    mov     r8, [rsp+60h]
    mov     [r8], eax
    mov     eax, 1
    add     rsp, 48h
    ret

jgi_not_found:
    xor     eax, eax
    add     rsp, 48h
    ret
json_get_int ENDP

END
