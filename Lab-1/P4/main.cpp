#include<fstream>
#include<iostream>
#include<string>

using namespace std;

int main(){
    ifstream file("keyfile");
    if (!file) {
        cerr << "Error opening keyfile" << endl;
        return 1;
    }
    
    string key;
    getline(file, key);
    file.close();
    
    cout << key << endl; // Print the key read from the file
    cout << key.size() << endl; // Print the size of the key

    ifstream file2("ciphertext.enc");
    if (!file2) {
        cerr << "Error opening ciphertext.enc" << endl;
        return 1;
    }
    string ciphertext;
    getline(file2, ciphertext);
    file2.close();

    cout << ciphertext << endl; // Print the ciphertext read from the file
    cout << ciphertext.size() << endl; // Print the size of the ciphertext
    return 0;
}