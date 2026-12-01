// Detector probe: use of std::string after std::move.
// Defect: source.size() after source was moved into moved.
// Expected: clang-tidy (bugprone-use-after-move only) -
// bugprone-use-after-move.
#include <string>
#include <utility>

int main() {
    std::string source = "alarm";
    std::string moved = std::move(source);
    return static_cast<int>(source.size() + moved.size());
}
