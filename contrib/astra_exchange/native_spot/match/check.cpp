#include "replay.h"

#include <iostream>
#include <string>

int main(int argc, char** argv)
{
    using namespace Consensus::AstraMatch;
    if (argc != 4) return 23;
    int h{std::stoi(argv[3])};
    const auto domain{Domain(argv[1],argv[2],h)};
    std::cout << domain << '\n';
    Replay state;
    std::string line;
    while (std::getline(std::cin,line)) {
        if (line=="B") {
            if (++h > std::stoi(argv[3])+WINDOW) return 1;
            state.NewBlock();
        } else if (line.starts_with("O ")) {
            if (h==std::stoi(argv[3]) || !state.Add(std::string_view{line}.substr(2),domain,h)) return 1;
        } else if (line=="R") {
            std::cout << state.Root(domain) << '\n';
        } else return 23;
    }
    return 0;
}
