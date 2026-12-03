// fileseal-gui — Dear ImGui drag-and-drop SHA-256 & AES-256-GCM utility

#include "fileseal/crypto.hpp"

#include "imgui.h"
#include "imgui_impl_glfw.h"
#include "imgui_impl_opengl3.h"
#include <GLFW/glfw3.h>

#include <cstring>
#include <string>
#include <vector>

namespace {

struct AppState {
    char filePath[512] = "";
    char outPath[512] = "";
    char password[256] = "";
    char expectedHash[128] = "";
    bool showPassword = false;
    std::string lastHash;
    std::string status = "Drag and drop a file onto this window or enter a path.";
    bool statusIsError = false;
};

AppState* gState = nullptr;

void onFileDrop(GLFWwindow*, int count, const char** paths) {
    if (count > 0 && gState) {
        std::strncpy(gState->filePath, paths[0], sizeof(gState->filePath) - 1);
        gState->status = std::string("Dropped: ") + paths[0];
        gState->statusIsError = false;
    }
}

}  // namespace

int main() {
    if (!glfwInit()) return 1;
    glfwWindowHint(GLFW_CONTEXT_VERSION_MAJOR, 3);
    glfwWindowHint(GLFW_CONTEXT_VERSION_MINOR, 3);
    glfwWindowHint(GLFW_OPENGL_PROFILE, GLFW_OPENGL_CORE_PROFILE);

    GLFWwindow* window = glfwCreateWindow(900, 560, "fileseal — SHA-256 & AES-256-GCM", nullptr, nullptr);
    if (!window) { glfwTerminate(); return 1; }
    glfwMakeContextCurrent(window);
    glfwSwapInterval(1);

    AppState st;
    gState = &st;
    glfwSetDropCallback(window, onFileDrop);

    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGui::StyleColorsDark();
    ImGui_ImplGlfw_InitForOpenGL(window, true);
    ImGui_ImplOpenGL3_Init("#version 330");

    while (!glfwWindowShouldClose(window)) {
        glfwPollEvents();
        ImGui_ImplOpenGL3_NewFrame();
        ImGui_ImplGlfw_NewFrame();
        ImGui::NewFrame();

        ImGui::SetNextWindowPos(ImVec2(0, 0));
        ImGui::SetNextWindowSize(ImGui::GetIO().DisplaySize);
        ImGui::Begin("fileseal", nullptr,
                     ImGuiWindowFlags_NoResize | ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoCollapse |
                         ImGuiWindowFlags_NoTitleBar);

        ImGui::InputText("Input File / Dir", st.filePath, sizeof(st.filePath));
        ImGui::InputText("Output File (optional)", st.outPath, sizeof(st.outPath));
        ImGui::Separator();

        if (ImGui::BeginTabBar("SealTabs")) {
            if (ImGui::BeginTabItem("Hash & Verify (SHA-256)")) {
                if (ImGui::Button("Compute SHA-256")) {
                    try {
                        st.lastHash = fileseal::sha256File(st.filePath);
                        st.status = "SHA-256 computed successfully.";
                        st.statusIsError = false;
                    } catch (const std::exception& e) {
                        st.status = e.what();
                        st.statusIsError = true;
                    }
                }
                if (!st.lastHash.empty()) {
                    ImGui::TextWrapped("SHA-256: %s", st.lastHash.c_str());
                }
                ImGui::InputText("Expected SHA-256", st.expectedHash, sizeof(st.expectedHash));
                if (ImGui::Button("Verify Hash")) {
                    try {
                        std::string actual;
                        bool ok = fileseal::verifySha256File(st.filePath, st.expectedHash, &actual);
                        st.lastHash = actual;
                        st.status = ok ? "OK — SHA-256 hash matches!" : "MISMATCH — file integrity check failed!";
                        st.statusIsError = !ok;
                    } catch (const std::exception& e) {
                        st.status = e.what();
                        st.statusIsError = true;
                    }
                }
                ImGui::EndTabItem();
            }

            if (ImGui::BeginTabItem("Encrypt / Decrypt (AES-256-GCM)")) {
                ImGuiInputTextFlags pwFlags = st.showPassword ? 0 : ImGuiInputTextFlags_Password;
                ImGui::InputText("Passphrase", st.password, sizeof(st.password), pwFlags);
                ImGui::SameLine();
                ImGui::Checkbox("Show", &st.showPassword);

                if (ImGui::Button("Encrypt (AES-256-GCM)")) {
                    try {
                        std::string out = std::strlen(st.outPath) ? st.outPath : (std::string(st.filePath) + ".sealed");
                        fileseal::encryptFileGcm(st.filePath, out, st.password);
                        st.status = "Encrypted -> " + out;
                        st.statusIsError = false;
                    } catch (const std::exception& e) {
                        st.status = e.what();
                        st.statusIsError = true;
                    }
                }
                ImGui::SameLine();
                if (ImGui::Button("Decrypt")) {
                    try {
                        std::string out = std::strlen(st.outPath) ? st.outPath : (std::string(st.filePath) + ".decrypted");
                        fileseal::decryptFile(st.filePath, out, st.password);
                        st.status = "Decrypted -> " + out;
                        st.statusIsError = false;
                    } catch (const std::exception& e) {
                        st.status = e.what();
                        st.statusIsError = true;
                    }
                }
                ImGui::EndTabItem();
            }
            ImGui::EndTabBar();
        }

        ImGui::Separator();
        ImGui::TextColored(st.statusIsError ? ImVec4(1, 0.35f, 0.35f, 1) : ImVec4(0.4f, 1, 0.5f, 1),
                           "%s", st.status.c_str());

        ImGui::End();
        ImGui::Render();
        int w, h;
        glfwGetFramebufferSize(window, &w, &h);
        glViewport(0, 0, w, h);
        glClearColor(0.09f, 0.10f, 0.12f, 1.0f);
        glClear(GL_COLOR_BUFFER_BIT);
        ImGui_ImplOpenGL3_RenderDrawData(ImGui::GetDrawData());
        glfwSwapBuffers(window);
    }

    ImGui_ImplOpenGL3_Shutdown();
    ImGui_ImplGlfw_Shutdown();
    ImGui::DestroyContext();
    glfwDestroyWindow(window);
    glfwTerminate();
    return 0;
}
