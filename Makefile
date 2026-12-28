CXX ?= g++
AR ?= ar
CXXFLAGS ?= -O2 -g
CXXFLAGS += -std=c++17 -Wall -Wextra -Wpedantic -Iinclude
LDFLAGS ?=
LDLIBS ?= -ldl -lpthread

LIB_SRCS := $(wildcard src/*.cpp)
LIB_OBJS := $(patsubst src/%.cpp,build/%.o,$(LIB_SRCS))
LIB := build/libfmcos.a

CLI := build/fmcos-cli
TEST := build/fmcos-tests

.PHONY: all clean test cli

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

clean:
	rm -rf build
