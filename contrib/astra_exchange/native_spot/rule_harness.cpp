// Compile against the exact native rule and vendored SHA256 from the checked-out worktree.
#include <consensus/astra_spot.h>

#include <algorithm>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

using Consensus::AstraSpot::Transcript;
int main(int argc, char** argv)
{
    if (argc != 4) return 23;
    const auto height{std::stoi(argv[1])};
    const std::string_view parent{argv[2]}, domain{argv[3]};
    Transcript checker;
    std::string text;
    int coinbase, zero;
    while (std::cin >> coinbase >> zero >> text) {
        if (text.size() % 2) return 23;
        std::vector<unsigned char> script;
        for (std::size_t i = 0; i < text.size(); i += 2) {
            script.push_back(static_cast<unsigned char>(std::stoul(text.substr(i, 2), nullptr, 16)));
        }
        if (!checker.Push(script, coinbase != 0, zero != 0, height, parent, domain)) return 1;
    }
    return checker.Finish() ? 0 : 1;
}
