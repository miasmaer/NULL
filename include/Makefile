CXX      := g++
CXXFLAGS := -std=c++17 -Wall -Wextra -O2 -Iinclude
LDFLAGS  := -lpcap -lncurses -pthread

SRC_DIR  := src
BUILD_DIR:= build
BIN      := null

SRCS := $(wildcard $(SRC_DIR)/*.cpp)
OBJS := $(patsubst $(SRC_DIR)/%.cpp,$(BUILD_DIR)/%.o,$(SRCS))
DEPS := $(OBJS:.o=.d)

.PHONY: all clean install uninstall debug run deps install-deps

all: $(BIN)

$(BIN): $(OBJS)
	$(CXX) $(OBJS) -o $@ $(LDFLAGS)

$(BUILD_DIR)/%.o: $(SRC_DIR)/%.cpp | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) -MMD -MP -c $< -o $@

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

debug: CXXFLAGS += -g -O0 -DDEBUG
debug: clean all

run: all
	sudo ./$(BIN)

# Install the compiler and development libraries needed to build NULL.
# This is explicit so a normal `make` never changes system packages.
deps install-deps:
	@set -eu; \
	if [ ! -r /etc/os-release ]; then \
		echo "Cannot detect Linux distribution: /etc/os-release is missing." >&2; \
		exit 1; \
	fi; \
	. /etc/os-release; \
	id="$${ID:-}"; \
	case "$$id" in \
		debian|ubuntu|linuxmint|pop|kali|elementary|zorin) \
			manager=apt-get; packages="build-essential libpcap-dev libncurses-dev" ;; \
		fedora|rhel|centos|rocky|almalinux|ol) \
			if command -v dnf >/dev/null 2>&1; then manager=dnf; else manager=yum; fi; \
			packages="gcc-c++ make libpcap-devel ncurses-devel" ;; \
		arch|manjaro|endeavouros) \
			manager=pacman; packages="base-devel libpcap ncurses" ;; \
		opensuse*|suse) \
			manager=zypper; packages="gcc-c++ make libpcap-devel ncurses-devel" ;; \
		alpine) \
			manager=apk; packages="build-base libpcap-dev ncurses-dev" ;; \
		void) \
			manager=xbps-install; packages="base-devel libpcap-devel ncurses-devel" ;; \
		gentoo) \
			manager=emerge; packages="sys-devel/gcc sys-devel/make net-libs/libpcap sys-libs/ncurses" ;; \
		*) \
			case " $${ID_LIKE:-} " in \
				*" debian "*|*" ubuntu "*) manager=apt-get; packages="build-essential libpcap-dev libncurses-dev" ;; \
				*" fedora "*|*" rhel "*) if command -v dnf >/dev/null 2>&1; then manager=dnf; else manager=yum; fi; packages="gcc-c++ make libpcap-devel ncurses-devel" ;; \
				*" arch "*) manager=pacman; packages="base-devel libpcap ncurses" ;; \
				*" suse "*) manager=zypper; packages="gcc-c++ make libpcap-devel ncurses-devel" ;; \
				*) \
					echo "Unsupported or unrecognized distribution: $${PRETTY_NAME:-$$id}" >&2; \
					echo "Install a C++17 compiler, make, libpcap development files, and ncurses development files manually." >&2; \
					exit 1 ;; \
			esac ;; \
	esac; \
	if ! command -v "$$manager" >/dev/null 2>&1; then \
		echo "Required package manager '$$manager' was not found." >&2; \
		exit 1; \
	fi; \
	if [ "$$(id -u)" -eq 0 ]; then run=""; \
	elif command -v sudo >/dev/null 2>&1; then run=sudo; \
	else echo "Install with root privileges or install sudo, then retry 'make deps'." >&2; exit 1; fi; \
	case "$$manager" in \
		apt-get) $$run apt-get update && $$run apt-get install -y $$packages ;; \
		dnf|yum) $$run "$$manager" install -y $$packages ;; \
		pacman) $$run pacman -S --needed --noconfirm $$packages ;; \
		zypper) $$run zypper --non-interactive install $$packages ;; \
		apk) $$run apk add $$packages ;; \
		xbps-install) $$run xbps-install -Sy $$packages ;; \
		emerge) $$run emerge --ask $$packages ;; \
	esac

install: all
	install -Dm755 $(BIN) /usr/local/bin/$(BIN)

uninstall:
	rm -f /usr/local/bin/$(BIN)

clean:
	rm -rf $(BUILD_DIR) $(BIN)

-include $(DEPS)
