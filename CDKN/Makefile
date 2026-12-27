CXXFLAGS ?= -std=c++17 -O2 -Wall
CPPFLAGS += -Isrc
HEADERS = $(wildcard src/*/*.hpp)

TOOLS = do_truy_van tien_ich
SCRIPTS = danh_gia_lab so_sanh rut_gon
ALL_BINS = easm $(TOOLS) $(SCRIPTS)

all: $(ALL_BINS)

easm: src/main.cpp $(HEADERS)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) $< -o $@ $(LDFLAGS) -lcurl -pthread

$(TOOLS): %: tools/%.cpp
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) $< -o $@ $(LDFLAGS)

$(SCRIPTS): %: scripts/%.cpp
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) $< -o $@ $(LDFLAGS)

clean:
	rm -f $(ALL_BINS)
