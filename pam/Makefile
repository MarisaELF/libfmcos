CXX ?= g++
CXXFLAGS ?= -O2 -g
CXXFLAGS += -std=c++17 -Wall -Wextra -Wpedantic -fPIC -I../include -I.

LIB_SRCS := $(wildcard ../src/*.cpp)
LIB_OBJS := $(patsubst ../src/%.cpp,build/%.o,$(LIB_SRCS))
CORE_OBJS := build/login_card.o
PAM_SRCS := pam_fmcos.cpp

BUILD_DIR := build
PAM_SO := $(BUILD_DIR)/pam_fmcos.so
TOOL := $(BUILD_DIR)/fmcos-login-card
TEST := $(BUILD_DIR)/fmcos-pam-tests
TEST_SRC := tests/test_login_card.cpp

.PHONY: all clean test

all: $(PAM_SO) $(TOOL)

$(BUILD_DIR):
	@mkdir -p $(BUILD_DIR)

$(BUILD_DIR)/%.o: ../src/%.cpp | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD_DIR)/login_card.o: login_card.cpp login_card.hpp | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD_DIR)/pam_fmcos.o: pam_fmcos.cpp login_card.hpp | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD_DIR)/fmcos_login_card.o: fmcos_login_card.cpp login_card.hpp | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD_DIR)/test_login_card.o: tests/test_login_card.cpp login_card.hpp | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(PAM_SO): $(BUILD_DIR)/pam_fmcos.o $(CORE_OBJS) $(LIB_OBJS)
	$(CXX) -shared $(CXXFLAGS) $^ -ldl -lpam -o $@

$(TOOL): $(BUILD_DIR)/fmcos_login_card.o $(CORE_OBJS) $(LIB_OBJS)
	$(CXX) $(CXXFLAGS) $^ -ldl -o $@

$(TEST): $(BUILD_DIR)/test_login_card.o $(CORE_OBJS) $(LIB_OBJS)
	$(CXX) $(CXXFLAGS) $^ -ldl -o $@

test: $(TOOL) $(PAM_SO) $(TEST)
	./$(TEST)

clean:
	rm -rf $(BUILD_DIR)
