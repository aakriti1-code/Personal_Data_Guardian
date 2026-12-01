CC = gcc
CXX = g++
CFLAGS = -O2 -Wall -Wextra -std=c11
CXXFLAGS = -O2 -Wall -Wextra -std=c++17

BUILD_DIR = build
ifeq ($(OS),Windows_NT)
	TARGET = $(BUILD_DIR)/pdg_scanner.exe
	MKDIR = if not exist $(BUILD_DIR) mkdir $(BUILD_DIR)
else
	TARGET = $(BUILD_DIR)/pdg_scanner
	MKDIR = mkdir -p $(BUILD_DIR)
endif

all: $(TARGET)

$(TARGET): c_file_utils.c c_file_utils.h dsa_engine.cpp dsa_engine.hpp main_scanner.cpp
	$(MKDIR)
	$(CC) $(CFLAGS) -c c_file_utils.c -o $(BUILD_DIR)/c_file_utils.o
	$(CXX) $(CXXFLAGS) -c dsa_engine.cpp -o $(BUILD_DIR)/dsa_engine.o
	$(CXX) $(CXXFLAGS) -c main_scanner.cpp -o $(BUILD_DIR)/main_scanner.o
	$(CXX) $(CXXFLAGS) $(BUILD_DIR)/c_file_utils.o $(BUILD_DIR)/dsa_engine.o $(BUILD_DIR)/main_scanner.o -o $(TARGET) -lm

clean:
	rm -rf $(BUILD_DIR)/*.o $(BUILD_DIR)/*.exe $(BUILD_DIR)/pdg_scanner
