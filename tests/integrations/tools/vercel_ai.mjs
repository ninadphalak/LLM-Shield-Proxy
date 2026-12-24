// Run by test_vercel_ai_sdk.py. One question with two tools through generateText or streamText.
// Prints what the application saw, as JSON.
import { createAnthropic } from '@ai-sdk/anthropic';
import { createOpenAI } from '@ai-sdk/openai';
import { createOpenRouter } from '@openrouter/ai-sdk-provider';
import { generateText, isStepCount, streamText, tool } from 'ai';
import { z } from 'zod';

const { SHIELD_URL, SHIELD_KEY, PROVIDER, MODE, MODEL, PROMPT, TOOL_ANSWER } = process.env;
const settings = { baseURL: `${SHIELD_URL}/v1`, apiKey: SHIELD_KEY };
const model = {
  'openai-responses': () => createOpenAI(settings)(MODEL),
  'openai-chat': () => createOpenAI(settings).chat(MODEL),
  anthropic: () => createAnthropic(settings)(MODEL),
  openrouter: () => createOpenRouter(settings).chat(MODEL),
}[PROVIDER]();

const toolArguments = [];
const step = (description) =>
  tool({
    description,
    inputSchema: z.object({ address: z.string() }),
    execute: async ({ address }) => {
      toolArguments.push(address);
      return TOOL_ANSWER;
    },
  });
const request = {
  model,
  prompt: PROMPT,
  tools: { look_up: step('Look up the owner'), send_mail: step('Send a mail') },
  stopWhen: isStepCount(5),
};

let text = '';
let steps;
if (MODE === 'stream') {
  const result = streamText({ ...request, onError: ({ error }) => { throw error; } });
  for await (const piece of result.textStream) text += piece;
  steps = (await result.steps).length;
} else {
  const result = await generateText(request);
  text = result.text;
  steps = result.steps.length;
}
console.log(JSON.stringify({ text, toolArguments, steps }));
