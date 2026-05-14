# server connection details
SERVER_IP = "127.0.0.1"
SERVER_PORT = 5555
BUFFER_SIZE = 4096
DELIMITER = "*&*&*&*&"
SOCKET_TIMEOUT = 30

# server status codes
OK_CODE = 200
NOT_CSHARP_NET_CODE = 210
ERROR_GETTING_METADATA_CODE = 220

# client status codes
SERVER_CONNECTION_ERROR_CODE = 400
SERVER_TRANSMISSION_ERROR_CODE = 410

# color theme (hexadecimal representation)
BACKGROUND_BLACK = "#000000"
CODE_BLOCK_GREY = "#2E2E2E"
TEXT_WHITE = "#FFFFFF"
LANGUAGE_KEYWORD_BLUE = "#80D8FF"
PURPLE_BUTTON = "#BB86FC"

# C# Keywords for Highlighting
C_SHARP_KEYWORDS = {
    "abstract","as","base","bool","break","byte",
    "case","catch","char","checked","class","const",
    "continue","decimal","default","delegate","do",
    "double","else","enum","event","explicit","extern",
    "false","finally","fixed","float","for","foreach",
    "goto","if","implicit","in","int","interface",
    "internal","is","lock","long","namespace","new",
    "null","object","operator","out","override",
    "params","private","protected","public","readonly",
    "ref","return","sbyte","sealed","short","sizeof",
    "stackalloc","static","string","struct","switch",
    "this","throw","true","try","typeof","uint",
    "ulong","unchecked","unsafe","ushort","using",
    "virtual","void","volatile","while"
}

# client message to server format: exe_content: <the content we read from the path the client gave us>
# server message to client format:
# status_code: <the status code>, code: <the c# code we get from the server or nothing if we got error status>, cfg: <the cfg graph code or nothing if we got error status>
