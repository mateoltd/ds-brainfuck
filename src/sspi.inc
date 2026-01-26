; SSPI / SChannel Structure Definitions for MASM x64

; Consts
SECPKG_CRED_OUTBOUND        EQU 2
SCHANNEL_CRED_VERSION       EQU 4
ISC_REQ_SEQUENCE_DETECT     EQU 00000008h
ISC_REQ_REPLAY_DETECT       EQU 00000004h
ISC_REQ_CONFIDENTIALITY     EQU 00000010h
ISC_REQ_ALLOCATE_MEMORY     EQU 00000100h
ISC_REQ_STREAM              EQU 00008000h
ISC_REQ_MANUAL_CRED_VALIDATION EQU 00080000h

SECBUFFER_EMPTY             EQU 0
SECBUFFER_DATA              EQU 1
SECBUFFER_TOKEN             EQU 2
SECBUFFER_EXTRA             EQU 5
SECBUFFER_MISSING           EQU 4
SECBUFFER_STREAM_TRAILER    EQU 6
SECBUFFER_STREAM_HEADER     EQU 7

SEC_E_OK                    EQU 0
SEC_I_CONTINUE_NEEDED       EQU 00090312h
SEC_E_INCOMPLETE_MESSAGE    EQU 80090318h
SEC_I_CONTEXT_EXPIRED       EQU 00090317h

; Structs

; SecHandle (CredHandle, CtxtHandle) - 2x QWORD
SecHandle STRUCT
    dwLower QWORD ?
    dwUpper QWORD ?
SecHandle ENDS

; SecBuffer - 12 bytes + padding = 16 bytes aligned? 
; ULONG cbBuffer; ULONG BufferType; PVOID pvBuffer;
; x64: 4 + 4 + 8 = 16 bytes.
SecBuffer STRUCT
    cbBuffer    DWORD ?
    BufferType  DWORD ?
    pvBuffer    QWORD ?
SecBuffer ENDS

; SecBufferDesc - 16 bytes
; ULONG ulVersion; ULONG cBuffers; PSecBuffer pBuffers;
SecBufferDesc STRUCT
    ulVersion   DWORD ?
    cBuffers    DWORD ?
    pBuffers    QWORD ?     ; Pointer to array of SecBuffer
SecBufferDesc ENDS

; SCHANNEL_CRED - Version 4 (approx 80-96 bytes depending on alignment/fields)
; DWORD dwVersion; DWORD cCreds; PVOID paCred; HCERTSTORE hRootStore; ...
; For simple client usage we mostly need dwVersion=4 and zero the rest.
; We will allocate a chunk of memory (e.g. 128 bytes) and just set dwVersion.
SCHANNEL_CRED_SIZE EQU 128

; TimeStamp (LARGE_INTEGER)
TimeStamp STRUCT
    LowPart     DWORD ?
    HighPart    DWORD ?
TimeStamp ENDS

