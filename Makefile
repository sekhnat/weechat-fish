# WeeChat >= 3.2 keeps scripts in its XDG data directory.
# Override for a custom home, e.g.: make install WEECHAT_DATA_DIR=/path/to/dir
WEECHAT_DATA_DIR ?= $(or $(WEECHAT_HOME),$(or $(XDG_DATA_HOME),$(HOME)/.local/share)/weechat)

.PHONY: all install uninstall test test-unit lint

all:
	@echo "Nothing to build: fish.py is a single Python file."
	@echo "Run 'make install' to install it in $(WEECHAT_DATA_DIR)/python"

install:
	@mkdir -p "$(WEECHAT_DATA_DIR)/python/autoload"
	@install -m 644 fish.py "$(WEECHAT_DATA_DIR)/python/fish.py"
	@ln -sf ../fish.py "$(WEECHAT_DATA_DIR)/python/autoload/fish.py"
	@echo "Installed. Run '/python load fish.py' inside WeeChat (it is autoloaded from now on)."

uninstall:
	@rm -f "$(WEECHAT_DATA_DIR)/python/autoload/fish.py" "$(WEECHAT_DATA_DIR)/python/fish.py"

test:
	python3 -m pytest tests

# unit and crypto tests only: no WeeChat needed
test-unit:
	python3 -m pytest tests/test_*.py

lint:
	ruff check fish.py tests
