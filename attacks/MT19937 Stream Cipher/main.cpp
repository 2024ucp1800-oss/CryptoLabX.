
#include <iostream>
#include <vector>
#include <string>
#include <random>
#include <ctime>
#include <iomanip>
#include <cstdint>

using namespace std;

// ==========================================
// PART A: MT19937 STREAM CIPHER
// ==========================================

// Generate keystream and XOR with data
vector<unsigned char> encryptDecrypt(
    const vector<unsigned char>& data,
    uint32_t seed)
{
    mt19937 rng(seed);

    vector<unsigned char> result;

    for (int i = 0; i < data.size(); i++)
    {
        unsigned char key = rng() & 0xFF;

        result.push_back(data[i] ^ key);
    }

    return result;
}

// Convert string to byte vector
vector<unsigned char> toBytes(string s)
{
    return vector<unsigned char>(s.begin(), s.end());
}

// Convert byte vector to string
string toString(vector<unsigned char> data)
{
    return string(data.begin(), data.end());
}

// Print data in hexadecimal
void printHex(vector<unsigned char> data)
{
    for (int i = 0; i < data.size(); i++)
    {
        cout << hex << setw(2) << setfill('0')
             << (int)data[i] << " ";
    }

    cout << dec << endl;
}

// Check whether plaintext contains 14 consecutive A's
bool containsA(vector<unsigned char> data)
{
    int count = 0;

    for (int i = 0; i < data.size(); i++)
    {
        if (data[i] == 'A')
            count++;
        else
            count = 0;

        if (count == 14)
            return true;
    }

    return false;
}

// ==========================================
// PART A: MAIN DEMONSTRATION
// ==========================================

void partA()
{
    cout << "\n========== PART A ==========\n";

    // 1. Test encryption and decryption
    string message = "Hello MT19937 Stream Cipher";

    uint32_t testSeed = 12345;

    vector<unsigned char> plain = toBytes(message);

    vector<unsigned char> cipher =
        encryptDecrypt(plain, testSeed);

    vector<unsigned char> decrypted =
        encryptDecrypt(cipher, testSeed);

    cout << "\nOriginal Message: " << message;

    cout << "\nEncrypted Ciphertext: ";
    printHex(cipher);

    cout << "Decrypted Message: "
         << toString(decrypted) << endl;

    // 2. Generate random plaintext
    random_device rd;

    mt19937 randomGenerator(rd());

    uniform_int_distribution<int> lengthDist(5, 20);
    uniform_int_distribution<int> charDist(32, 126);
    uniform_int_distribution<int> seedDist(0, 65535);

    int prefixLength = lengthDist(randomGenerator);

    string secret = "";

    for (int i = 0; i < prefixLength; i++)
    {
        secret += char(charDist(randomGenerator));
    }

    // Add 14 consecutive A characters
    secret += "AAAAAAAAAAAAAA";

    // Random 16-bit seed
    uint32_t secretSeed = seedDist(randomGenerator);

    vector<unsigned char> secretPlain = toBytes(secret);

    vector<unsigned char> secretCipher =
        encryptDecrypt(secretPlain, secretSeed);

    cout << "\n----- Seed Recovery Challenge -----\n";

    cout << "Original Plaintext: " << secret << endl;

    cout << "Actual Seed: " << secretSeed << endl;

    cout << "Ciphertext (HEX): ";
    printHex(secretCipher);

    // 3. Brute-force all 65536 seeds
    cout << "\nSearching all 65536 seeds...\n";

    int recoveredSeed = -1;

    vector<unsigned char> recoveredPlain;

    int matchingSeeds = 0;

    for (int seed = 0; seed <= 65535; seed++)
    {
        vector<unsigned char> candidate =
            encryptDecrypt(secretCipher, seed);

        if (containsA(candidate))
        {
            recoveredSeed = seed;
            recoveredPlain = candidate;
            matchingSeeds++;
        }
    }

    // 4. Display recovered result
    if (recoveredSeed != -1)
    {
        cout << "\nRecovered Seed: "
             << recoveredSeed << endl;

        cout << "Matching Seeds Found: "
             << matchingSeeds << endl;

        cout << "Recovered Plaintext: "
             << toString(recoveredPlain) << endl;

        // Verify complete plaintext
        vector<unsigned char> verify =
            encryptDecrypt(secretCipher, recoveredSeed);

        cout << "\nFull Decryption Verification: "
             << toString(verify) << endl;

        if (verify == secretPlain && containsA(verify))
            cout << "PART A VERIFICATION SUCCESSFUL\n";
        else
            cout << "PART A VERIFICATION FAILED\n";
    }
    else
    {
        cout << "No matching seed found.\n";
    }
}

// ==========================================
// PART B: PASSWORD RESET TOKEN
// ==========================================

// Generate 16-byte token from timestamp
vector<unsigned char> generateToken(uint32_t timestamp)
{
    mt19937 rng(timestamp);

    vector<unsigned char> token;

    for (int i = 0; i < 16; i++)
    {
        unsigned char byte = rng() & 0xFF;

        token.push_back(byte);
    }

    return token;
}

// ==========================================
// PART B: TOKEN PREDICTION
// ==========================================

void partB()
{
    cout << "\n========== PART B ==========\n";

    // 1. Record current Unix timestamp
    uint32_t T = (uint32_t)time(nullptr);

    // 2. Generate reset token
    vector<unsigned char> token = generateToken(T);

    cout << "\nOriginal Timestamp: " << T << endl;

    cout << "Generated Reset Token: ";
    printHex(token);

    // 3. Define search interval
    int range = 300;

    uint32_t recoveredTime = 0;

    int matching = 0;

    int tested = 0;

    cout << "\nSearching timestamps from "
         << T - range << " to "
         << T + range << endl;

    // 4. Test every possible timestamp
    for (uint32_t candidateTime = T - range;
         candidateTime <= T + range;
         candidateTime++)
    {
        tested++;

        vector<unsigned char> candidateToken =
            generateToken(candidateTime);

        if (candidateToken == token)
        {
            recoveredTime = candidateTime;
            matching++;
        }
    }

    // 5. Display results
    cout << "\nCandidates Tested: " << tested << endl;

    cout << "Matching Timestamps: " << matching << endl;

    if (matching > 0)
    {
        cout << "Recovered Timestamp: "
             << recoveredTime << endl;

        // Verify recovered timestamp
        vector<unsigned char> verifyToken =
            generateToken(recoveredTime);

        cout << "\nRegenerated Token: ";
        printHex(verifyToken);

        if (verifyToken == token)
            cout << "PART B VERIFICATION SUCCESSFUL\n";
        else
            cout << "PART B VERIFICATION FAILED\n";
    }
    else
    {
        cout << "Timestamp not recovered.\n";
    }
}

// ==========================================
// MAIN FUNCTION
// ==========================================

int main()
{
    partA();

    partB();

    return 0;
}
