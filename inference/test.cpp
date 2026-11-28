#include "csv.hpp"
#include <sstream>
#include <iostream>
#include <functional>
using namespace sentinel::inference;
void require(bool pass) {if(!pass) throw std::runtime_error("test failed");}
void rejects(const std::function<void()>& f) {bool caught=false;try {f();}catch(const std::runtime_error&) {caught=true;}require(caught);}
std::string header() {
    std::string s;for(auto n:data::kNumericNames) s+=std::string(n)+",";
    for(auto n:data::kCategoryNames) s+=std::string(n)+",";
    s.pop_back();return s;
}
int main() {
    try {
        check_environment();
        require(!malicious(std::nextafter(.6,0.0)));require(malicious(.6));require(malicious(std::nextafter(.6,1.0)));
        Input input;for(std::size_t i=0;i<24;++i) input.numeric[i]=data::kNumeric[i].mean;
        auto e=transform(input);for(float x:e) require(x==0);
        for(std::size_t i=0;i<24;++i) {
            input.numeric[i]=std::numeric_limits<double>::quiet_NaN();
            const auto& n=data::kNumeric[i];require(transform(input)[i]==static_cast<float>((n.median-n.mean)/n.scale));
            input.numeric[i]=n.mean;
        }
        for(const auto& c:data::kIndicators) {
            input.categorical[c.raw].set(c.category);require(transform(input)[c.slot]==1);
            input.categorical[c.raw].set("UNKNOWN");require(transform(input)[c.slot]==0);
        }
        input.numeric[0]=std::numeric_limits<double>::infinity();rejects([&]{(void)transform(input);});
        input.numeric[0]=std::numeric_limits<double>::max();rejects([&]{(void)transform(input);});
        require(Csv::number(" -2.5e+2 ")==-250);require(std::isnan(Csv::number("")));require(Csv::number("1e-999")==0);
        for(auto bad:{"inf","0x1p1","1a","+","1e","1e999"}) rejects([&]{(void)Csv::number(bad);});
        std::string row;for(int i=0;i<24;++i) row+="0,";row+="udp,-,REQ";
        std::istringstream valid(header()+"\r\n"+row+"\r\n");Csv csv(valid);require(csv.next(valid,input));require(input.categorical[0].view()=="udp");require(!csv.next(valid,input));
        std::istringstream quotes(header()+"\n"+row.substr(0,row.size()-9)+"\"u,d\",\"a\"\"b\",REQ\n");Csv q(quotes);require(q.next(quotes,input));require(input.categorical[0].view()=="u,d");require(input.categorical[1].view()=="a\"b");
        for(const auto& bad:std::array<std::string,6>{"",header()+",dur\n",header()+"\n0\n",header()+"\n\"unterminated\n",header()+"\n"+std::string(16385,'a'),header()+"\n"+row+",extra"})
            rejects([&]{std::istringstream s(bad);Csv r(s);while(r.next(s,input)) {}});
        std::size_t leaves=0;for(std::size_t i=0;i<data::kNodes.size();++i) {
            const auto& n=data::kNodes[i];
            if(n.left<0) {++leaves;require(n.right<0);require(std::abs(n.p0+n.p1-1)<1e-14);}
            else {require(n.left>static_cast<int>(i)&&n.right>static_cast<int>(i));require(n.right<179);require(n.feature>=0&&data::kSlot[static_cast<std::size_t>(n.feature)]>=0);}
        }
        require(leaves==90);std::cout<<"inference tests passed\n";return 0;
    }catch(const std::exception& e) {std::cerr<<e.what()<<'\n';return 1;}
}
