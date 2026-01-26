; Discord Bot Entry Point - Integrated TLS/WebSocket/Gateway
OPTION PROLOGUE:none
OPTION EPILOGUE:none

EXTERN ExitProcess:PROC
EXTERN log_cstrln:PROC
EXTERN log_ptr64:PROC
EXTERN net_init:PROC
EXTERN net_cleanup:PROC
EXTERN net_tcp_connect:PROC
EXTERN net_close:PROC
EXTERN net_set_timeout:PROC
EXTERN config_load_token_heap:PROC
EXTERN heap_free:PROC
EXTERN heap_alloc:PROC
EXTERN mem_cpy:PROC
EXTERN ws_make_client_key_heap:PROC
EXTERN http_ws_request_heap:PROC
EXTERN str_len:PROC

; TLS/WS Imports
EXTERN tls_alloc_context:PROC
EXTERN tls_init_creds:PROC
EXTERN tls_handshake:PROC
EXTERN tls_send_encrypted:PROC
EXTERN tls_recv_decrypted:PROC
EXTERN ws_read_frame:PROC
EXTERN ws_send_frame:PROC

; JSON Imports
EXTERN json_get_int:PROC

.data
    msg_boot      db "Discord Bot Bootstrapping...", 0
    msg_token_ok  db "Token loaded.", 0
    msg_token_err db "Error: Could not load token.", 0
    msg_net_init  db "Winsock initialized.", 0
    msg_conn_ok   db "Connected to gateway.discord.gg:443", 0
    msg_conn_err  db "Error: TCP Connection failed.", 0
    msg_tls_ctx   db "TLS Context allocated.", 0
    msg_tls_creds db "TLS Credentials initialized.", 0
    msg_tls_ok    db "TLS Handshake complete.", 0
    msg_tls_err   db "Error: TLS Handshake failed.", 0
    msg_ws_req    db "Sending WebSocket Upgrade...", 0
    msg_ws_ok     db "WebSocket Handshake sent.", 0
    msg_ws_resp   db "Received WebSocket Handshake response.", 0
    msg_ws_err    db "Error: WebSocket Handshake failed.", 0
    msg_gw_loop   db "Entering Gateway Loop...", 0
    msg_hb_int    db "Heartbeat Interval (ms):", 0
    msg_id_sent   db "Identify Sent.", 0
    msg_hb_sent   db "Heartbeat Sent.", 0
    msg_err_parse db "Error: JSON Parse failed (Hello).", 0
    msg_err_hello db "Error: Not Opcode 10 (Hello).", 0
    msg_timeout   db "Timeout (tick).", 0
    msg_msg_recv  db "Message Received (Opcode 1).", 0
    
    gateway_host  db "gateway.discord.gg", 0
    gateway_path  db "/?v=10&encoding=json", 0
    
    key_op        db '"op":', 0
    key_hb        db '"heartbeat_interval":', 0
    
    ; Identify Payload Parts
    ; {"op":2,"d":{"token":"
    id_part1      db '{"op":2,"d":{"token":"', 0
    ; ","intents":513,"properties":{"os":"windows","browser":"asm_bot","device":"asm_bot"}}}
    id_part2      db '","intents":513,"properties":{"os":"windows","browser":"asm_bot","device":"asm_bot"}}}', 0
    
    ; Heartbeat Payload
    hb_payload    db '{"op":1,"d":null}', 0

    align 8
    bot_token     dq 0
    tls_ctx       dq 0
    socket        dq 0
    hb_interval   dd 0
    hb_countdown  dd 0

    ; Response buffer for frames (reused)
    resp_buf      db 4096 dup(0)

.code
main PROC
    sub     rsp, 88h                 ; Shadow space + locals

    lea     rcx, msg_boot
    call    log_cstrln

    ; 1. Load Token
    lea     rcx, bot_token
    call    config_load_token_heap
    test    eax, eax
    jnz     err_token
    lea     rcx, msg_token_ok
    call    log_cstrln

    ; 2. Net Init
    call    net_init
    test    eax, eax
    jnz     err_net
    lea     rcx, msg_net_init
    call    log_cstrln

    ; 3. TCP Connect
    lea     rcx, gateway_host
    mov     edx, 443
    lea     r8,  socket
    call    net_tcp_connect
    test    eax, eax
    jnz     err_conn
    lea     rcx, msg_conn_ok
    call    log_cstrln

    ; 4. TLS Init
    call    tls_alloc_context
    test    rax, rax
    jz      err_tls
    mov     tls_ctx, rax
    mov     rcx, socket
    mov     rdx, tls_ctx
    mov     [rdx], rcx
    
    lea     rcx, msg_tls_ctx
    call    log_cstrln

    mov     rcx, tls_ctx
    call    tls_init_creds
    test    eax, eax
    jnz     err_tls
    lea     rcx, msg_tls_creds
    call    log_cstrln

    ; 5. TLS Handshake
    mov     rcx, tls_ctx
    lea     rdx, gateway_host
    call    tls_handshake
    test    eax, eax
    jnz     err_tls
    lea     rcx, msg_tls_ok
    call    log_cstrln

    ; 6. WebSocket Upgrade
    lea     rcx, [rsp+40h]           ; key_b64 ptr
    call    ws_make_client_key_heap
    test    eax, eax
    jnz     err_ws
    
    lea     rcx, gateway_host
    lea     rdx, gateway_path
    mov     r8,  [rsp+40h]           ; key
    lea     r9,  [rsp+48h]           ; req_str ptr
    call    http_ws_request_heap
    
    lea     rcx, msg_ws_req
    call    log_cstrln
    
    mov     rcx, [rsp+48h]
    call    str_len
    mov     r8d, eax                 ; len
    
    mov     rcx, tls_ctx
    mov     rdx, [rsp+48h]           ; req
    call    tls_send_encrypted
    test    eax, eax
    js      err_ws_send
    
    lea     rcx, msg_ws_ok
    call    log_cstrln

    mov     rcx, [rsp+40h]
    call    heap_free
    mov     rcx, [rsp+48h]
    call    heap_free

    ; Read Handshake Response
    mov     rcx, tls_ctx
    lea     rdx, resp_buf
    mov     r8d, 4095
    call    tls_recv_decrypted
    test    eax, eax
    jle     err_ws_recv
    lea     rcx, msg_ws_resp
    call    log_cstrln

    ; 7. Read Hello (First Frame)
    lea     rcx, msg_gw_loop
    call    log_cstrln

    mov     rcx, tls_ctx
    lea     rdx, resp_buf
    mov     r8d, 4095
    lea     r9, [rsp+50h]            ; opcode ptr
    call    ws_read_frame
    test    eax, eax
    jle     gw_err_hello
    
    ; Parse Hello
    ; Null terminate payload
    lea     rcx, resp_buf
    mov     byte ptr [rcx+rax], 0
    
    lea     rcx, resp_buf
    lea     rdx, key_op
    lea     r8,  [rsp+60h]      ; &op
    call    json_get_int
    test    eax, eax
    jz      err_parse
    
    mov     eax, [rsp+60h]
    cmp     eax, 10
    jne     err_not_hello

    lea     rcx, resp_buf
    lea     rdx, key_hb
    lea     r8,  hb_interval    ; global
    call    json_get_int
    test    eax, eax
    jz      err_parse

    lea     rcx, msg_hb_int
    call    log_cstrln
    mov     eax, hb_interval
    mov     rcx, rax
    call    log_ptr64

    ; 8. Send Identify
    lea     rcx, id_part1
    call    str_len
    mov     r12, rax
    lea     rcx, id_part2
    call    str_len
    mov     r13, rax
    lea     rcx, bot_token
    mov     rcx, [rcx]
    call    str_len
    mov     r14, rax
    
    mov     rcx, r12
    add     rcx, r13
    add     rcx, r14
    inc     rcx
    mov     r15, rcx
    call    heap_alloc
    mov     rdi, rax
    
    mov     rcx, rdi
    lea     rdx, id_part1
    mov     r8, r12
    call    mem_cpy
    
    lea     rcx, [rdi+r12]
    mov     rdx, bot_token
    mov     rdx, [rdx]
    mov     r8, r14
    call    mem_cpy
    
    lea     rcx, [rdi+r12+r14]
    lea     rdx, id_part2
    mov     r8, r13
    call    mem_cpy
    
    mov     rcx, tls_ctx
    mov     edx, 1           ; Text
    mov     r8,  rdi
    mov     r9d, r15d
    dec     r9d              ; len (exclude NUL)
    call    ws_send_frame
    
    mov     rcx, rdi
    call    heap_free
    lea     rcx, msg_id_sent
    call    log_cstrln

    ; 9. Loop
    ; Set Timeout 1000ms
    mov     rcx, socket
    mov     edx, 1000
    call    net_set_timeout
    
    mov     eax, hb_interval
    mov     hb_countdown, eax

loop_gw:
    ; Check countdown
    cmp     hb_countdown, 0
    jg      loop_recv
    ; Send Heartbeat
    call    send_heartbeat
    mov     eax, hb_interval
    mov     hb_countdown, eax

loop_recv:
    mov     rcx, tls_ctx
    lea     rdx, resp_buf
    mov     r8d, 4095
    lea     r9, [rsp+50h]
    call    ws_read_frame
    
    cmp     eax, 0
    jg      loop_msg
    
    ; Error or Timeout
    ; Check if -10060 (WSAETIMEDOUT)
    cmp     eax, -10060
    je      loop_tick
    
    ; Real error?
    jmp     loop_gw_err

loop_tick:
    ; Timeout, subtract 1000 from countdown
    lea     rcx, msg_timeout
    ; call    log_cstrln ; reduce spam
    sub     hb_countdown, 1000
    jmp     loop_gw

loop_msg:
    ; Got message
    lea     rcx, msg_msg_recv
    call    log_cstrln
    ; TODO: Parse Dispatch / Message Create
    
    ; Reset countdown? No, independent.
    ; But receiving takes time? Assume instant for MVP.
    jmp     loop_gw

loop_gw_err:
    ; Fatal
    mov     ecx, eax
    call    ExitProcess

    xor     ecx, ecx
    call    ExitProcess

; Helper to send HB
send_heartbeat:
    sub     rsp, 28h
    lea     rcx, msg_hb_sent
    call    log_cstrln
    
    lea     rcx, hb_payload
    call    str_len
    mov     r9d, eax
    
    mov     rcx, tls_ctx
    mov     edx, 1       ; Text
    lea     r8,  hb_payload
    call    ws_send_frame
    
    add     rsp, 28h
    ret

; Error Handlers
err_token:
    mov ecx, 1
    call ExitProcess
err_net:
    mov ecx, 2
    call ExitProcess
err_conn:
    mov ecx, 3
    call ExitProcess
err_tls:
    mov ecx, 4
    call ExitProcess
err_ws:
    mov ecx, 5
    call ExitProcess
err_ws_send:
    mov ecx, 6
    call ExitProcess
err_ws_recv:
    mov ecx, 7
    call ExitProcess
gw_err_hello:
    mov ecx, 8
    call ExitProcess
err_parse:
    lea rcx, msg_err_parse
    call log_cstrln
    mov ecx, 9
    call ExitProcess
err_not_hello:
    lea rcx, msg_err_hello
    call log_cstrln
    mov ecx, 10
    call ExitProcess
err_oom:
    mov ecx, 11
    call ExitProcess

main ENDP
END
