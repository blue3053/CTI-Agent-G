import os
import json
import google.generativeai as genai
from src.utils.config_loader import settings

class GeminiClient:
    def __init__(self):
        # GEMINI_API_KEY가 없으면 GOOGLE_API_KEY 폴백 사용
        api_key = os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY")
        if not api_key:
            print("[Warning] No API key found for Gemini in environment variables.")
        genai.configure(api_key=api_key)
        self.config = settings.config.get("llm", {})
        self.max_retries = self.config.get("max_retries", 2)

    def call_gemini(self, prompt: str, model_key: str = "analysis_model", schema=None) -> dict:
        # config.yaml의 llm 설정에서 모델명 획득
        model_name = self.config.get(model_key, "gemini-3.5-flash")
        model_name_api = model_name

        generation_config = {}
        if schema or "json" in prompt.lower():
            generation_config["response_mime_type"] = "application/json"
            if schema:
                generation_config["response_schema"] = schema

        retries = 0
        while retries <= self.max_retries:
            try:
                model = genai.GenerativeModel(model_name_api)
                response = model.generate_content(
                    prompt,
                    generation_config=genai.GenerationConfig(**generation_config)
                )
                
                # 결과 파싱
                res_text = response.text.strip()
                # Markdown JSON Block 제거
                if res_text.startswith("```json"):
                    res_text = res_text[7:]
                if res_text.endswith("```"):
                    res_text = res_text[:-3]
                res_text = res_text.strip()
                
                parsed_json = json.loads(res_text)
                return parsed_json
            except json.JSONDecodeError as je:
                retries += 1
                print(f"[Warning] JSON decode failed (attempt {retries}/{self.max_retries + 1}): {je}. Retrying...")
                if retries > self.max_retries:
                    raise je
            except Exception as e:
                # API 호출 오류 등 처리
                retries += 1
                print(f"[Error] Gemini API error (attempt {retries}/{self.max_retries + 1}): {e}.")
                if retries > self.max_retries:
                    # 최종 실패 시 빈 딕셔너리 반환하여 파이프라인 정지 방지
                    return {}

    def get_embedding(self, text: str) -> list:
        model_name = self.config.get("embedding_model", "text-embedding-004")
        model_name_api = f"models/{model_name}" if not model_name.startswith("models/") else model_name
        try:
            result = genai.embed_content(
                model=model_name_api,
                content=text,
                task_type="semantic_similarity"
            )
            return result["embedding"]
        except Exception as e:
            print(f"[Error] Gemini Embedding API error: {e}")
            return [0.0] * 768

# 싱글톤 인스턴스 제공
gemini_client = GeminiClient()
