#pragma once  
#include <iostream>
#include <vector>  
#include <fstream>  

class FileUtils  
{  
public:  
	static void readBinFile(const std::string& filePath, std::vector<char>& buffer);
     
};