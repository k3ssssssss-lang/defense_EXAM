#pragma once

#include <string>
#include <vector>

namespace exam {

enum class QuestionType {
    SingleChoice,
    ShortAnswer,
    CodeAnswer
};

struct Question {
    int id = 0;
    QuestionType type = QuestionType::SingleChoice;
    int points = 0;
    std::wstring title;
    std::wstring prompt;
    std::vector<std::wstring> options; // 仅 SingleChoice 使用
    int correctOption = -1;            // -1 表示不自动评分
};

struct ExamPaper {
    std::wstring title = L"2026 计算机基础与程序设计模拟赛";
    std::wstring subtitle = L"正式竞赛作答环境";
    int durationSeconds = 60 * 60; // 60 分钟
    std::vector<Question> questions;
};

struct ExamState {
    int currentIndex = 0;
    std::vector<int> selectedOptions;    // -1 表示未选
    std::vector<std::wstring> textAnswers;
    std::vector<bool> flagged;           // 标记复查
    int remainingSeconds = 60 * 60;
    bool submitted = false;
    int totalScore = 0;
    int maxAutoScore = 0;
};

inline ExamPaper CreateSamplePaper() {
    ExamPaper paper;
    paper.questions = {
        {
            1, QuestionType::SingleChoice, 20, L"进制转换",
            L"二进制数 1010₂ 对应的十进制数值是多少？",
            { L"8", L"10", L"12", L"16" },
            1
        },
        {
            2, QuestionType::SingleChoice, 20, L"系统基础",
            L"以下哪一项属于操作系统（Operating System）？",
            { L"Microsoft Excel", L"Google Chrome", L"Linux", L"MySQL" },
            2
        },
        {
            3, QuestionType::SingleChoice, 20, L"数据存储",
            L"在计算机体系结构中，1 字节（Byte）等于多少位（bit）？",
            { L"4", L"8", L"16", L"32" },
            1
        },
        {
            4, QuestionType::SingleChoice, 20, L"计算机网络",
            L"超文本传输协议 HTTP（未加密）的默认服务端口号是？",
            { L"21", L"22", L"80", L"443" },
            2
        },
        {
            5, QuestionType::SingleChoice, 20, L"存储介质",
            L"下列哪种存储设备在断电后会丢失其中保存的数据？",
            { L"随机存取存储器（RAM）", L"固态硬盘（SSD）", L"USB 闪存盘", L"只读光盘（CD-ROM）" },
            0
        },
        {
            6, QuestionType::CodeAnswer, 0, L"算法与网络简答",
            L"简述 TCP 与 UDP 的核心区别；若在低延迟实时竞技或远程监控场景下传输状态心跳，你会优先选择哪种协议？说明理由。（本题不计入客观分）",
            {},
            -1
        }
    };
    return paper;
}

inline ExamState CreateInitialState(const ExamPaper& paper) {
    ExamState st;
    size_t n = paper.questions.size();
    st.selectedOptions.assign(n, -1);
    st.textAnswers.assign(n, L"");
    st.flagged.assign(n, false);
    st.remainingSeconds = paper.durationSeconds;
    for (const auto& q : paper.questions) {
        if (q.type == QuestionType::SingleChoice && q.correctOption >= 0) {
            st.maxAutoScore += q.points;
        }
    }
    return st;
}

} // namespace exam
