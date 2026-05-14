#include <thread>
#include <vector>
#include <iostream>

#include "DecompilerSession.h"
#include "json.hpp"
#include <winsock2.h>

#pragma comment(lib, "ws2_32.lib")
using json = nlohmann::json;

#define SERVER_LISTEN_PORT 5555


void HandleClient(SOCKET clientSocket) {
    uint32_t expectedSize = 0;

    // read 4 bytes size header from the client message
    int bytesRead = recv(clientSocket, (char*)&expectedSize, sizeof(uint32_t), 0);

    if (bytesRead != sizeof(uint32_t))
    {
        std::cerr << "Failed to read size header." << std::endl;
        closesocket(clientSocket);
        return;
    }

    std::cout << "Client sending " << expectedSize << " bytes." << std::endl;

    // read the binary data until we have expectedSize bytes
    std::vector<char> exeBuffer(expectedSize);
    uint32_t totalReceived = 0;

    while (totalReceived < expectedSize) {
        int r = recv(clientSocket, exeBuffer.data() + totalReceived, expectedSize - totalReceived, 0);
        if (r <= 0) break; // connection closed or error
        totalReceived += r;
    }

    if (totalReceived == expectedSize) {
        // process the raw buffer directly 
        DecompilerSession session;
        DecompilerResult result = session.process(exeBuffer);

        // send JSON response (with delimiter so client knows we're done)
        json jRes;
        jRes["status_code"] = result.status_code;
        jRes["code"] = result.code;
        jRes["cfg"] = result.cfg;

        std::string responseStr = jRes.dump() + "*&*&*&*&";
        send(clientSocket, responseStr.c_str(), (int)responseStr.length(), 0);
    }
    else {
        std::cerr << "Incomplete file received." << std::endl;
    }

    closesocket(clientSocket);
}

int main() {
    // Initialize your OpCode table ONCE
    InitializeOpCodeTable();

    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);

    SOCKET server = socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr = { AF_INET, htons(SERVER_LISTEN_PORT), INADDR_ANY };

    bind(server, (struct sockaddr*)&addr, sizeof(addr));
    listen(server, SOMAXCONN);

    std::cout << "Server started. Waiting for binary connections..." << std::endl;

    while (true) 
    {
        SOCKET client = accept(server, NULL, NULL);
        if (client != INVALID_SOCKET) 
        {
            std::thread(HandleClient, client).detach();
        }
    }

    closesocket(server);
    WSACleanup();
    return 0;
}
