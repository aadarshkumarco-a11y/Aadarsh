#include <jni.h>
#include <string>
#include <android/log.h>
#include <curl/curl.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/err.h>
#include <openssl/md5.h>
#include <openssl/aes.h>
#include <json.hpp>
#include <obfuscate.h>
#include "oxorany.h"
#include <openssl/sha.h>
#include "StrEnc.h"
#include <zlib.h>  // For CRC32
using json = nlohmann::ordered_json;

time_t rng = 0;
std::string Enc;
static char ZENINOP[64];
static std::string exdate = oxorany ("NULL");

std::string g_Token, g_Auth;

bool xConnected = false, xServerConnection = false, memek = false;


extern "C"
JNIEXPORT jstring JNICALL
Java_com_privatesrcfiles_MAct_exdate(JNIEnv *env, jclass clazz) {
    return env->NewStringUTF(exdate.c_str());
}
extern "C" JNIEXPORT jstring JNICALL
Java_com_privatesrcfiles_MAct_ZENINOP(JNIEnv *env, jobject activityObject) {
    return env->NewStringUTF(ZENINOP);
}
extern "C"
JNIEXPORT jstring JNICALL
Java_com_privatesrcfiles_LogAct_GetKey(JNIEnv *env, jobject thiz) {
    return env->NewStringUTF(oxorany("https://t.me/PRIVATE_SRC_FILES")); // Link Channel
}


extern "C"
JNIEXPORT jstring JNICALL
Java_com_privatesrcfiles_utils_Downtwo_Version(JNIEnv *env, jclass clazz) {
    return env->NewStringUTF(oxorany("1.0"));
}



extern "C"
JNIEXPORT jstring JNICALL
Java_com_privatesrcfiles_utils_Downtwo_Link(JNIEnv *env, jclass clazz) {
    return env->NewStringUTF(oxorany("https://google.com"));
}


extern "C"
JNIEXPORT jstring JNICALL
Java_com_privatesrcfiles_BoxApplication_getSdkKey(JNIEnv *env, jclass clazz) {
    return env->NewStringUTF(oxorany("PRIVATE_SRC_FILES"));//sdk key
}


const char *GetAndroidID(JNIEnv *env, jobject context) {
    jclass contextClass = env->FindClass("android/content/Context");
    jmethodID getContentResolverMethod = env->GetMethodID(contextClass,"getContentResolver","()Landroid/content/ContentResolver;");
    jclass settingSecureClass = env->FindClass("android/provider/Settings$Secure");
    jmethodID getStringMethod = env->GetStaticMethodID(settingSecureClass,"getString", "(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;");

    auto obj = env->CallObjectMethod(context, getContentResolverMethod);
    auto str = (jstring) env->CallStaticObjectMethod(settingSecureClass, getStringMethod, obj,env->NewStringUTF("android_id"));
    return env->GetStringUTFChars(str, 0);
}

const char *GetDeviceModel(JNIEnv *env) {
    jclass buildClass = env->FindClass("android/os/Build");
    jfieldID modelId = env->GetStaticFieldID(buildClass, "MODEL","Ljava/lang/String;");

    auto str = (jstring) env->GetStaticObjectField(buildClass, modelId);
    return env->GetStringUTFChars(str, 0);
}

const char *GetDeviceBrand(JNIEnv *env) {
    jclass buildClass = env->FindClass("android/os/Build");
    jfieldID modelId = env->GetStaticFieldID(buildClass, "BRAND","Ljava/lang/String;");

    auto str = (jstring) env->GetStaticObjectField(buildClass, modelId);
    return env->GetStringUTFChars(str, 0);
}

const char *GetPackageName(JNIEnv *env, jobject context) {
    jclass contextClass = env->FindClass("android/content/Context");
    jmethodID getPackageNameId = env->GetMethodID(contextClass, "getPackageName","()Ljava/lang/String;");

    auto str = (jstring) env->CallObjectMethod(context, getPackageNameId);
    return env->GetStringUTFChars(str, 0);
}

const char *GetDeviceUniqueIdentifier(JNIEnv *env, const char *uuid) {
    jclass uuidClass = env->FindClass("java/util/UUID");

    auto len = strlen(uuid);

    jbyteArray myJByteArray = env->NewByteArray(len);
    env->SetByteArrayRegion(myJByteArray, 0, len, (jbyte *) uuid);

    jmethodID nameUUIDFromBytesMethod = env->GetStaticMethodID(uuidClass,"nameUUIDFromBytes","([B)Ljava/util/UUID;");
    jmethodID toStringMethod = env->GetMethodID(uuidClass, "toString","()Ljava/lang/String;");

    auto obj = env->CallStaticObjectMethod(uuidClass, nameUUIDFromBytesMethod, myJByteArray);
    auto str = (jstring) env->CallObjectMethod(obj, toStringMethod);
    return env->GetStringUTFChars(str, 0);
}

struct MemoryStruct {
    char *memory;
    size_t size;
};

static size_t WriteMemoryCallback(void *contents, size_t size, size_t nmemb, void *userp) {
    size_t realsize = size * nmemb;
    struct MemoryStruct *mem = (struct MemoryStruct *) userp;

    mem->memory = (char *) realloc(mem->memory, mem->size + realsize + 1);
    if (mem->memory == NULL) {
        return 0;
    }

    memcpy(&(mem->memory[mem->size]), contents, realsize);
    mem->size += realsize;
    mem->memory[mem->size] = 0;

    return realsize;
}
std::string CalcMD5(std::string s) {
    std::string result;

    unsigned char hash[MD5_DIGEST_LENGTH];
    char tmp[4];

    MD5_CTX md5;
    MD5_Init(&md5);
    MD5_Update(&md5, s.c_str(), s.length());
    MD5_Final(hash, &md5);
    for (unsigned char i : hash) {
        sprintf(tmp, "%02x", i);
        result += tmp;
    }
    return result;
}

std::string CalcSHA256(std::string s) {
    std::string result;

    unsigned char hash[SHA256_DIGEST_LENGTH];
    char tmp[4];

    SHA256_CTX sha256;
    SHA256_Init(&sha256);
    SHA256_Update(&sha256, s.c_str(), s.length());
    SHA256_Final(hash, &sha256);
    for (unsigned char i : hash) {
        sprintf(tmp, "%02x", i);
        result += tmp;
    }
    return result;
}



extern "C"
JNIEXPORT jstring JNICALL
Java_com_privatesrcfiles_LogAct_Check(JNIEnv *env,
                                      jclass clazz,
                                      jobject mContext,
                                      jstring mUserKey) {

    auto user_key = env->GetStringUTFChars(mUserKey, 0);

    std::string errMsg;

    struct MemoryStruct chunk{};
    chunk.memory = (char *) malloc(1);
    chunk.size = 0;

    CURL *curl;
    CURLcode res;

    xConnected = false;

    curl = curl_easy_init();

    if (curl) {

        char url[1000];

        sprintf(url,
                oxorany("https://iridescent-griffin-45e289.netlify.app/nexus-keys.json"));

        curl_easy_setopt(curl, CURLOPT_URL, url);
        curl_easy_setopt(curl, CURLOPT_HTTPGET, 1L);
        curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);

        struct curl_slist *headers = NULL;

        headers = curl_slist_append(headers,
                                    oxorany("Accept: application/json"));

        curl_easy_setopt(curl,
                         CURLOPT_HTTPHEADER,
                         headers);

        curl_easy_setopt(curl,
                         CURLOPT_WRITEFUNCTION,
                         WriteMemoryCallback);

        curl_easy_setopt(curl,
                         CURLOPT_WRITEDATA,
                         (void *) &chunk);

        curl_easy_setopt(curl,
                         CURLOPT_SSL_VERIFYPEER,
                         0L);

        curl_easy_setopt(curl,
                         CURLOPT_SSL_VERIFYHOST,
                         0L);

        res = curl_easy_perform(curl);

        if (res == CURLE_OK) {

            try {

                json result = json::parse(chunk.memory);

                bool found = false;

                for (auto &k : result["keys"]) {

                    std::string key =
                            k["key"].get<std::string>();

                    std::string status =
                            k["status"].get<std::string>();

                    if (key == user_key &&
                        status == "active") {

                        found = true;

                        exdate =
                                k["expiresAt"].get<std::string>();

                        break;
                    }
                }

                if (found) {

                    xConnected = true;
                    xServerConnection = true;
                    memek = true;

                    strcpy(ZENINOP, "VALID");

                } else {

                    errMsg = "Invalid Key";
                }

            } catch (json::exception &e) {

                errMsg = e.what();
            }

        } else {

            errMsg = curl_easy_strerror(res);
        }
    }

    curl_easy_cleanup(curl);

    return xConnected
           ? env->NewStringUTF("OK")
           : env->NewStringUTF(errMsg.c_str());
}
