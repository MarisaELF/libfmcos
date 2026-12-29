CXX ?= g++
AR ?= ar
CXXFLAGS ?= -O2 
CXXFLAGS += -std=c++17 -Wall -Wextra -Wpedantic -Iinclude
LDFLAGS ?=
LDLIBS ?= -ldl

LIB_SRCS := $(wildcard src/*.cpp)
LIB_OBJS := $(patsubst src/%.cpp,build/%.o,$(LIB_SRCS))
LIB := build/libfmcos.a

CLI := build/fmcos-cli
TEST := build/fmcos-tests

.PHONY: all clean test cli pam pam-test

all: $(LIB) $(CLI)

cli: $(CLI)

$(LIB): $(LIB_OBJS)
	$(AR) rcs $@ $^

build/%.o: src/%.cpp
	@mkdir -p build
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(CLI): cli/main.cpp $(LIB)
	$(CXX) $(CXXFLAGS) cli/main.cpp $(LIB) $(LDFLAGS) $(LDLIBS) -o $@

$(TEST): tests/test_main.cpp $(LIB)
	$(CXX) $(CXXFLAGS) tests/test_main.cpp $(LIB) $(LDFLAGS) $(LDLIBS) -o $@

test: $(TEST)
	./$(TEST)

# PAM 登录卡模块、管理工具及其测试（需要 Linux PAM 开发头文件与 libpam）
pam:
	$(MAKE) -C pam

pam-test:
	$(MAKE) -C pam test

clean:
	rm -rf build pam/build
